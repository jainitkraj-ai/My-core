package org.mycore.inspector;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hardware/TEE-backed Android Keystore AES-256-GCM vault for the ASTRA pairing key.
 * Automatically migrates legacy plaintext SharedPreferences credentials on load and surfaces errors.
 */
public final class KeystoreCredentialVault {
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "mycore_astra_master_key_v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String PREF_NAME = "mycore_keystore_vault";
    private static final String LEGACY_PREF_NAME = "mycore_secure_prefs";
    private static final String FIELD_CIPHER_BLOB = "sealed_pairing_key_v1";
    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;

    private static volatile String lastError = "";

    private KeystoreCredentialVault() {}

    public static String getLastError() {
        return lastError;
    }

    private static SecretKey getOrCreateMasterKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            KeyStore.Entry entry = ks.getEntry(KEY_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            }
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            throw new IllegalStateException("Android API 23+ required for AndroidKeyStore AES-GCM");
        }
        KeyGenerator keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build();
        keyGen.init(spec);
        return keyGen.generateKey();
    }

    public static void savePairingKey(Context ctx, String pairingKey) throws Exception {
        if (pairingKey == null || pairingKey.trim().length() < 8) {
            throw new IllegalArgumentException("ASTRA pairing key must be at least 8 characters");
        }
        try {
            SecretKey masterKey = getOrCreateMasterKey();
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey);
            byte[] iv = cipher.getIV();
            byte[] ciphertext = cipher.doFinal(pairingKey.trim().getBytes(StandardCharsets.UTF_8));

            ByteBuffer packed = ByteBuffer.allocate(1 + iv.length + ciphertext.length);
            packed.put((byte) iv.length);
            packed.put(iv);
            packed.put(ciphertext);

            String b64 = Base64.encodeToString(packed.array(), Base64.NO_WRAP);
            SharedPreferences prefs = ctx.getApplicationContext()
                    .getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
            if (!prefs.edit().putString(FIELD_CIPHER_BLOB, b64).commit()) {
                throw new IllegalStateException("Failed to commit sealed pairing key to SharedPreferences");
            }

            // Scrub any legacy plaintext SharedPreferences file immediately
            ctx.getApplicationContext()
                    .getSharedPreferences(LEGACY_PREF_NAME, Context.MODE_PRIVATE)
                    .edit()
                    .clear()
                    .commit();
            lastError = "";
        } catch (Exception e) {
            lastError = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            throw e;
        }
    }

    private static String migrateLegacyPlaintextIfPresent(Context ctx) {
        SharedPreferences legacy = ctx.getApplicationContext()
                .getSharedPreferences(LEGACY_PREF_NAME, Context.MODE_PRIVATE);
        for (Object val : legacy.getAll().values()) {
            if (val instanceof String) {
                String candidate = ((String) val).trim();
                if (candidate.length() >= 8) {
                    try {
                        savePairingKey(ctx, candidate);
                        return candidate;
                    } catch (Exception e) {
                        lastError = "Legacy credential migration failed: " + e.getMessage();
                        return "";
                    }
                }
            }
        }
        return "";
    }

    public static String loadPairingKey(Context ctx) {
        try {
            SharedPreferences prefs = ctx.getApplicationContext()
                    .getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
            String b64 = prefs.getString(FIELD_CIPHER_BLOB, null);
            if (b64 == null || b64.isEmpty()) {
                return migrateLegacyPlaintextIfPresent(ctx);
            }
            byte[] raw = Base64.decode(b64, Base64.NO_WRAP);
            if (raw.length < 1 + GCM_IV_LEN + 16) {
                lastError = "Corrupted Keystore blob length";
                return "";
            }
            int ivLen = raw[0] & 0xFF;
            if (ivLen != GCM_IV_LEN || raw.length <= 1 + ivLen) {
                lastError = "Invalid Keystore IV length";
                return "";
            }
            byte[] iv = new byte[ivLen];
            System.arraycopy(raw, 1, iv, 0, ivLen);
            byte[] ciphertext = new byte[raw.length - 1 - ivLen];
            System.arraycopy(raw, 1 + ivLen, ciphertext, 0, ciphertext.length);

            SecretKey masterKey = getOrCreateMasterKey();
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] plain = cipher.doFinal(ciphertext);
            lastError = "";
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Exception e) {
            lastError = "Keystore load failed: " + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
            return "";
        }
    }

    public static void clearPairingKey(Context ctx) {
        ctx.getApplicationContext()
                .getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
                .edit()
                .clear()
                .commit();
    }
}
