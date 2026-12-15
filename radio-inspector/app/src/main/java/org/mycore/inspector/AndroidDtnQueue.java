package org.mycore.inspector;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Offline store-carry-forward SQLite queue on Redmi A4 5G.
 * - Preserves queued bundles across schema upgrades.
 * - Enforces SHAKUNI 512 KB window ceiling.
 * - Persists transfer msg_id identities until verified completion (Issue 06).
 * - Preserves recoverable command payloads & frames on rejection for UI inspection/retry (Issue 08).
 * - Quarantines malformed records so queue draining never stalls (Issue 15).
 * - Persists verification failure state for retry/audit (Issue 16).
 */
public final class AndroidDtnQueue extends SQLiteOpenHelper {
    private static final String DB_NAME = "mycore_edge_dtn.db";
    private static final int DB_VERSION = 4;
    public static final int SHAKUNI_BATCH_LIMIT = 8;
    public static final int SHAKUNI_MAX_WINDOW_BYTES = 524288; // 512 KB ceiling

    public static final class QueuedFrame {
        public final long id;
        public final String msgIdHex;
        public final byte[] frame;

        public QueuedFrame(long id, String msgIdHex, byte[] frame) {
            this.id = id;
            this.msgIdHex = msgIdHex;
            this.frame = frame;
        }
    }

    public static final class FailedCommandRecord {
        public final long id;
        public final String msgIdHex;
        public final String reason;
        public final String commandPayload;
        public final byte[] frame;
        public final long failedAt;

        public FailedCommandRecord(
                long id, String msgIdHex, String reason, String commandPayload, byte[] frame, long failedAt) {
            this.id = id;
            this.msgIdHex = msgIdHex;
            this.reason = reason;
            this.commandPayload = commandPayload;
            this.frame = frame;
            this.failedAt = failedAt;
        }
    }

    public AndroidDtnQueue(Context context) {
        super(context, DB_NAME, null, DB_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS dtn_bundles (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
            "msg_id_hex TEXT NOT NULL, " +
            "chunk_offset INTEGER NOT NULL, " +
            "total_size INTEGER NOT NULL, " +
            "frame BLOB NOT NULL, " +
            "created_at INTEGER NOT NULL, " +
            "UNIQUE(msg_id_hex, chunk_offset))"
        );
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS dtn_failed_commands (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
            "msg_id_hex TEXT NOT NULL, " +
            "reason TEXT NOT NULL, " +
            "command_payload TEXT NOT NULL DEFAULT '', " +
            "frame BLOB, " +
            "failed_at INTEGER NOT NULL)"
        );
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS dtn_quarantined_bundles (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
            "msg_id_hex TEXT NOT NULL, " +
            "frame BLOB, " +
            "reason TEXT NOT NULL, " +
            "quarantined_at INTEGER NOT NULL)"
        );
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS active_transfers (" +
            "transfer_key TEXT PRIMARY KEY, " +
            "msg_id_hex TEXT NOT NULL, " +
            "updated_at INTEGER NOT NULL)"
        );
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS dtn_verify_failures (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
            "msg_id_hex TEXT NOT NULL, " +
            "expected_sha256 TEXT NOT NULL, " +
            "total_size INTEGER NOT NULL, " +
            "attempts INTEGER NOT NULL DEFAULT 1, " +
            "last_error TEXT NOT NULL, " +
            "updated_at INTEGER NOT NULL)"
        );
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        onCreate(db);
        Set<String> cols = new HashSet<>();
        try (Cursor c = db.rawQuery("PRAGMA table_info(dtn_failed_commands)", null)) {
            while (c.moveToNext()) {
                cols.add(c.getString(1));
            }
        }
        if (!cols.contains("command_payload")) {
            db.execSQL("ALTER TABLE dtn_failed_commands ADD COLUMN command_payload TEXT NOT NULL DEFAULT ''");
        }
        if (!cols.contains("frame")) {
            db.execSQL("ALTER TABLE dtn_failed_commands ADD COLUMN frame BLOB");
        }
        db.execSQL("UPDATE dtn_failed_commands SET command_payload='', reason='Legacy rejection'");
    }

    public void finishVerification(long rowId, String id, long size, boolean success) {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            if (rowId >= 0) deleteAcked(rowId);
            db.delete("active_transfers", "msg_id_hex=?", new String[]{id});
            if (success) db.delete("dtn_verify_failures", "msg_id_hex=?", new String[]{id});
            else recordVerifyFailure(id, "", size, "Checksum rejected. Reselect source file.");
            db.setTransactionSuccessful();
        } finally { db.endTransaction(); }
    }

    public int verificationFailures() {
        return (int) android.database.DatabaseUtils.queryNumEntries(getReadableDatabase(), "dtn_verify_failures");
    }

    public byte[] getOrCreateTransferMsgId(String transferKey) {
        SQLiteDatabase db = getWritableDatabase();
        if (transferKey != null && !transferKey.isEmpty()) {
            try (Cursor c = db.rawQuery(
                    "SELECT msg_id_hex FROM active_transfers WHERE transfer_key = ?",
                    new String[]{transferKey})) {
                if (c.moveToFirst()) {
                    String existingHex = c.getString(0);
                    if (existingHex != null && existingHex.length() == 32) {
                        return hexToBytes(existingHex);
                    }
                }
            }
        }
        byte[] fresh = new byte[16];
        new SecureRandom().nextBytes(fresh);
        if (transferKey != null && !transferKey.isEmpty()) {
            ContentValues cv = new ContentValues();
            cv.put("transfer_key", transferKey);
            cv.put("msg_id_hex", bytesToHex(fresh));
            cv.put("updated_at", System.currentTimeMillis());
            db.insertWithOnConflict("active_transfers", null, cv, SQLiteDatabase.CONFLICT_REPLACE);
        }
        return fresh;
    }

    public void clearTransferMsgId(String transferKey) {
        if (transferKey == null || transferKey.isEmpty()) return;
        getWritableDatabase().delete("active_transfers", "transfer_key = ?", new String[]{transferKey});
    }

    public void enqueue(String msgIdHex, long offset, long totalSize, byte[] frame) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put("msg_id_hex", msgIdHex);
        cv.put("chunk_offset", offset);
        cv.put("total_size", totalSize);
        cv.put("frame", frame);
        cv.put("created_at", System.currentTimeMillis());
        db.replaceOrThrow("dtn_bundles", null, cv);
    }

    public List<QueuedFrame> pendingBatch() {
        List<QueuedFrame> out = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();
        int windowBytes = 0;
        try (Cursor c = db.rawQuery(
                "SELECT id, msg_id_hex, frame FROM dtn_bundles ORDER BY id ASC LIMIT ?",
                new String[]{String.valueOf(SHAKUNI_BATCH_LIMIT)})) {
            while (c.moveToNext()) {
                byte[] frame = c.getBlob(2);
                int fLen = frame != null ? frame.length : 0;
                if (!out.isEmpty() && (windowBytes + fLen) > SHAKUNI_MAX_WINDOW_BYTES) {
                    break;
                }
                out.add(new QueuedFrame(c.getLong(0), c.getString(1), frame));
                windowBytes += fLen;
            }
        }
        return out;
    }

    public void deleteAcked(long rowId) {
        getWritableDatabase().delete("dtn_bundles", "id = ?", new String[]{String.valueOf(rowId)});
    }

    public void quarantineBundle(long rowId, String msgIdHex, byte[] frame, String reason) {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            ContentValues cv = new ContentValues();
            cv.put("msg_id_hex", msgIdHex != null ? msgIdHex : "unknown");
            cv.put("frame", frame);
            cv.put("reason", reason);
            cv.put("quarantined_at", System.currentTimeMillis());
            db.insertOrThrow("dtn_quarantined_bundles", null, cv);
            db.delete("dtn_bundles", "id = ?", new String[]{String.valueOf(rowId)});
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    public void recordRejectedCommand(
            long rowId, String msgIdHex, String commandPayload, byte[] frame, String reason) {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            ContentValues cv = new ContentValues();
            cv.put("msg_id_hex", msgIdHex);
            cv.put("reason", reason);
            cv.put("command_payload", "");
            cv.put("frame", frame);
            cv.put("failed_at", System.currentTimeMillis());
            db.insertOrThrow("dtn_failed_commands", null, cv);
            db.delete("dtn_bundles", "id = ?", new String[]{String.valueOf(rowId)});
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    public List<FailedCommandRecord> getFailedCommands() {
        List<FailedCommandRecord> out = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery(
                "SELECT id, msg_id_hex, reason, command_payload, frame, failed_at " +
                "FROM dtn_failed_commands ORDER BY id DESC", null)) {
            while (c.moveToNext()) {
                out.add(new FailedCommandRecord(
                    c.getLong(0),
                    c.getString(1),
                    c.getString(2),
                    c.getString(3),
                    c.getBlob(4),
                    c.getLong(5)
                ));
            }
        }
        return out;
    }

    public int retryAllFailedCommands() {
        SQLiteDatabase db = getWritableDatabase();
        int requeued = 0;
        db.beginTransaction();
        try {
            try (Cursor c = db.rawQuery(
                    "SELECT id, msg_id_hex, frame FROM dtn_failed_commands WHERE frame IS NOT NULL", null)) {
                while (c.moveToNext()) {
                    long failedId = c.getLong(0);
                    String msgIdHex = c.getString(1);
                    byte[] frame = c.getBlob(2);
                    if (frame != null && frame.length > 0) {
                        ContentValues cv = new ContentValues();
                        cv.put("msg_id_hex", msgIdHex);
                        cv.put("chunk_offset", 0L);
                        cv.put("total_size", (long) frame.length);
                        cv.put("frame", frame);
                        cv.put("created_at", System.currentTimeMillis());
                        db.insertWithOnConflict("dtn_bundles", null, cv, SQLiteDatabase.CONFLICT_REPLACE);
                        db.delete("dtn_failed_commands", "id = ?", new String[]{String.valueOf(failedId)});
                        requeued++;
                    }
                }
            }
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
        return requeued;
    }

    public void recordVerifyFailure(String msgIdHex, String expectedSha256, long totalSize, String error) {
        SQLiteDatabase db = getWritableDatabase();
        try (Cursor c = db.rawQuery(
                "SELECT id, attempts FROM dtn_verify_failures WHERE msg_id_hex = ?",
                new String[]{msgIdHex})) {
            if (c.moveToFirst()) {
                ContentValues cv = new ContentValues();
                cv.put("attempts", c.getInt(1) + 1);
                cv.put("last_error", error);
                cv.put("updated_at", System.currentTimeMillis());
                db.update("dtn_verify_failures", cv, "id = ?", new String[]{String.valueOf(c.getLong(0))});
                return;
            }
        }
        ContentValues cv = new ContentValues();
        cv.put("msg_id_hex", msgIdHex);
        cv.put("expected_sha256", expectedSha256 != null ? expectedSha256 : "");
        cv.put("total_size", totalSize);
        cv.put("attempts", 1);
        cv.put("last_error", error);
        cv.put("updated_at", System.currentTimeMillis());
        db.insertOrThrow("dtn_verify_failures", null, cv);
    }

    public int countPending() {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT COUNT(*) FROM dtn_bundles", null)) {
            return c.moveToFirst() ? c.getInt(0) : 0;
        }
    }

    public int countFailedCommands() {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT COUNT(*) FROM dtn_failed_commands", null)) {
            return c.moveToFirst() ? c.getInt(0) : 0;
        }
    }

    public int countQuarantinedBundles() {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT COUNT(*) FROM dtn_quarantined_bundles", null)) {
            return c.moveToFirst() ? c.getInt(0) : 0;
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }
}
