"""Bounded, revocable server-side authentication sessions.

One portal worker. Restarts intentionally invalidate every login.
No tokens, credentials or session identities are persisted on disk.
"""
import secrets
import threading
import time


class Sessions:
    def __init__(self, clock=time.time, capacity=4096):
        self.clock = clock
        self.capacity = capacity
        self._rows = {}
        self._lock = threading.Lock()

    def issue(self, user):
        with self._lock:
            now = int(self.clock())
            self._rows = {k: v for k, v in self._rows.items() if v["expires"] > now}
            if len(self._rows) >= self.capacity or user["expires"] <= now:
                raise ValueError("Session limit or expiry")
            sid = secrets.token_urlsafe(32)
            self._rows[sid] = dict(user)
            return sid

    def get(self, sid, source):
        if not isinstance(sid, str):
            return None
        with self._lock:
            user = self._rows.get(sid)
            if not user:
                return None
            if user["expires"] <= self.clock() or user["ip"] != source:
                self._rows.pop(sid, None)
                return None
            return dict(user)

    def revoke(self, sid):
        if isinstance(sid, str):
            with self._lock:
                self._rows.pop(sid, None)
