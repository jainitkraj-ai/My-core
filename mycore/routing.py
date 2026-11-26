"""Transport-independent routing. No implicit internet or SMS fallback."""
import sqlite3
import uuid
from dataclasses import dataclass

@dataclass(frozen=True)
class Route:
    name: str
    authorized: bool
    reachable: bool
    public_internet: bool = False
    sms: bool = False
    local_only: bool = False

def select_route(routes, *, remote=True):
    return next((r for r in routes if r.authorized and r.reachable
                 and not r.public_internet and not r.sms
                 and not (remote and r.local_only)), None)

class Queue:
    """Persist transfer metadata; payload encryption belongs to ASTRA."""
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS transfers (id TEXT PRIMARY KEY, recipient TEXT NOT NULL, object_id TEXT NOT NULL, state TEXT NOT NULL)")
        self.db.commit()

    def enqueue(self, recipient, object_id):
        if not recipient or not object_id:
            raise ValueError("Recipient and object identity required")
        ident = uuid.uuid4().hex
        with self.db:
            self.db.execute("INSERT INTO transfers VALUES (?, ?, ?, ?)", (ident, recipient, object_id, "waiting_route"))
        return ident

    def pending(self):
        return self.db.execute("SELECT id, recipient, object_id FROM transfers WHERE state = 'waiting_route'").fetchall()

    def close(self):
        self.db.close()
