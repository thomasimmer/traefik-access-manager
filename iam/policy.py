"""Exact address policy and persistent, fail-closed JSON state."""
import contextlib
import fcntl
import ipaddress
import json
import logging
import os
import tempfile
import time
import uuid
from pathlib import Path

DURATIONS = (10, 30, 60, 120, 240, 480)
ROLES = {"Access.User", "Access.Admin", "Access.Approver", "Access.Auditor"}
LOG = logging.getLogger("iam.audit")
MAX_RECORDS = 10000
MAX_STATE_BYTES = 8 * 1024 * 1024


class InvalidAddress(ValueError):
    code = "invalid_address"


class BroadNetwork(InvalidAddress):
    pass


class Denied(ValueError):
    def __init__(self, message="", *, code="request_denied"):
        super().__init__(message)
        self.code = code


def address(value, public=False):
    """Reject ambiguous inputs; canonicalize IPv4-mapped IPv6."""
    if not isinstance(value, str) or not value or len(value) > 80 or "%" in value:
        raise InvalidAddress("Invalid address")
    try:
        if "/" in value:
            ip = ipaddress.ip_interface(value)
            if ip.network.prefixlen != ip.max_prefixlen:
                raise BroadNetwork("Only individual IP addresses are allowed")
            ip = ip.ip
        else:
            ip = ipaddress.ip_address(value)
    except BroadNetwork:
        raise
    except ValueError as exc:
        raise InvalidAddress("Invalid address") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # Only globally routable unicast; reject transition mechanisms as well.
    if public and (not ip.is_global or ip.is_multicast or ip.is_reserved or
                   ip.is_loopback or ip.is_link_local or ip.is_unspecified or
                   (ip.version == 6 and (ip.sixtofour or ip.teredo or ip.is_site_local or
                    ip not in ipaddress.ip_network("2000::/3")))):
        raise InvalidAddress("Public unicast address required")
    return str(ip)


def audit(event, **fields):
    LOG.info(json.dumps({"event": event, "timestamp": int(time.time()), **fields},
                        separators=(",", ":"), ensure_ascii=True))


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def empty_state():
    return {"schema": 1, "grants": [], "pending": [], "blocks": [], "strikes": []}


def _validate(state):
    if not isinstance(state, dict) or set(state) != set(empty_state()) or type(state["schema"]) is not int or state["schema"] != 1:
        raise ValueError("Invalid state schema")
    fields = {
        "grants": {"id", "user", "ip", "expires", "created", "approved_by"},
        "pending": {"id", "user", "ip", "expires", "created", "minutes"},
        "blocks": {"id", "user", "ip", "expires", "created"},
        "strikes": {"id", "user", "ip", "expires", "created"},
    }
    ids = set()
    for kind, keys in fields.items():
        rows = state[kind]
        if not isinstance(rows, list) or len(rows) > MAX_RECORDS:
            raise ValueError("Invalid records")
        for row in rows:
            if not isinstance(row, dict) or set(row) != keys:
                raise ValueError("Invalid record")
            for key in ("id", "user", "ip"):
                if not isinstance(row[key], str) or not 0 < len(row[key]) <= 256:
                    raise ValueError("Invalid record value")
            if row["id"] in ids:
                raise ValueError("Duplicate record")
            ids.add(row["id"])
            if address(row["ip"], public=kind in ("grants", "pending")) != row["ip"]:
                raise ValueError("Noncanonical IP")
            if any(type(row[k]) is not int or row[k] < 0 for k in ("created", "expires")):
                raise ValueError("Invalid timestamp")
            limit = {"grants": 28800, "pending": 86400, "blocks": 86400, "strikes": 86400}[kind]
            if not 0 < row["expires"] - row["created"] <= limit:
                raise ValueError("Invalid expiry")
            if kind == "pending" and (type(row["minutes"]) is not int or row["minutes"] not in DURATIONS):
                raise ValueError("Invalid duration")
            if kind == "grants" and (not isinstance(row["approved_by"], str) or not 0 < len(row["approved_by"]) <= 256):
                raise ValueError("Invalid approver")
    return state


class Store:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock

    def now(self):
        return int(self.clock())

    def read(self):
        # Atomic replacement gives readers a complete snapshot without a lock.
        with self.path.open("rb") as handle:
            data = handle.read(MAX_STATE_BYTES + 1)
        if len(data) > MAX_STATE_BYTES:
            raise ValueError("Oversized state")
        try:
            return _validate(json.loads(data, object_pairs_hook=unique_object))
        except InvalidAddress as exc:
            raise ValueError("Invalid state address") from exc

    def _write(self, state):
        payload = json.dumps(_validate(state), separators=(",", ":"), allow_nan=False)
        if len(payload.encode()) > MAX_STATE_BYTES:
            raise ValueError("Oversized state")
        fd, name = tempfile.mkstemp(prefix=".state-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(name, self.path)
            dfd = os.open(self.path.parent, os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    @contextlib.contextmanager
    def lock(self):
        with open(self.path.with_suffix(".lock"), "a", opener=lambda p, f: os.open(p, f, 0o600)) as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    def initialize(self):
        with self.lock():
            if self.path.exists():
                self.read()
                return
            self._write(empty_state())

    def active(self, rows, now):
        return [r for r in rows if r["created"] <= now < r["expires"]]

    def _prune(self, state, now):
        for key in ("grants", "pending", "blocks", "strikes"):
            state[key] = self.active(state[key], now)

    def blocked(self, state, ip, user=None, now=None):
        now = self.now() if now is None else now
        return any(r["ip"] == ip or (user is not None and r["user"] == user)
                   for r in self.active(state["blocks"], now))

    def authorize(self, ip, bypass=False):
        ip = address(ip)
        state = self.read()
        now = self.now()
        if self.blocked(state, ip, now=now):
            return False
        if bypass:
            return True
        try:
            address(ip, public=True)
        except InvalidAddress:
            return False
        return any(r["ip"] == ip and not self.blocked(state, ip, r["user"], now)
                   for r in self.active(state["grants"], now))

    def _record(self, user, ip, now, ttl, **extra):
        return {"id": str(uuid.uuid4()), "user": user, "ip": ip,
                "created": now, "expires": now + ttl, **extra}

    def submit(self, user, roles, source, minutes, extra):
        source = address(source)
        if not ({"Access.User", "Access.Admin"} & set(roles)):
            raise Denied("Role required", code="insufficient_permissions")
        if type(minutes) is not int or minutes not in DURATIONS:
            raise Denied("Invalid duration", code="invalid_duration")
        with self.lock():
            state = self.read()
            now = self.now()
            self._prune(state, now)
            if self.blocked(state, source, user, now):
                raise Denied("Temporarily blocked", code="account_blocked")
            try:
                targets = set()
                invalid = False
                for candidate in extra:
                    try:
                        targets.add(address(candidate, public=True))
                    except BroadNetwork:
                        raise
                    except InvalidAddress:
                        invalid = True
                if invalid:
                    raise InvalidAddress("Invalid extra address")
                if len(extra) > 5:
                    raise Denied("Maximum five additional addresses", code="too_many_addresses")
            except BroadNetwork:
                repeat = any(r["ip"] == source or r["user"] == user for r in state["strikes"])
                state["strikes"].append(self._record(user, source, now, 86400))
                state["blocks"].append(self._record(user, source, now, 86400 if repeat else 900))
                state["grants"] = [r for r in state["grants"] if r["user"] != user and r["ip"] != source]
                state["pending"] = [r for r in state["pending"] if r["user"] != user]
                self._write(state)
                audit("abuse_network", actor=user, source_ip=source, repeat=repeat)
                raise Denied("Network ranges prohibited; source and account blocked", code="broad_network_blocked")
            try:
                targets.add(address(source, public=True))
            except InvalidAddress:
                pass
            if not targets:
                raise Denied("No public IP to grant", code="no_public_address")
            count = 0
            events = []
            for ip in sorted(targets):
                if self.blocked(state, ip, now=now):
                    raise Denied("Target blocked", code="target_unavailable")
                immediate = ip == source or "Access.Admin" in roles
                kind = "grants" if immediate else "pending"
                row = self._record(user, ip, now, minutes * 60 if immediate else 86400,
                                   **({"approved_by": user} if immediate else {"minutes": minutes}))
                state[kind] = [r for r in state[kind] if not (r["ip"] == ip and r["user"] == user)]
                state[kind].append(row)
                events.append(("grant_created" if immediate else "approval_requested", ip, row["id"]))
                count += 1
            if sum(r["user"] == user for r in state["grants"] + state["pending"]) > 30:
                raise Denied("Active record limit reached", code="record_limit")
            self._write(state)
            for event, ip, record_id in events:
                audit(event, actor=user, source_ip=source, target_ip=ip, minutes=minutes, record_id=record_id)
            return count

    def action(self, actor, roles, source, action, record_id):
        with self.lock():
            state = self.read()
            now = self.now()
            self._prune(state, now)
            if self.blocked(state, source, actor, now):
                raise Denied("Temporarily blocked", code="account_blocked")
            admin = "Access.Admin" in roles
            if action in ("approve", "reject"):
                if not admin and "Access.Approver" not in roles:
                    raise Denied("Approver role required", code="insufficient_permissions")
                kind = "pending"
            elif action == "revoke":
                kind = "grants"
            elif action == "cancel":
                kind = "pending"
            elif action == "unblock" and admin:
                kind = "blocks"
            else:
                raise Denied("Unknown or unauthorized action", code="invalid_action")
            row = next((r for r in state[kind] if r["id"] == record_id), None)
            if row is None:
                raise Denied("Record not found", code="record_unavailable")
            if action in ("approve", "reject") and row["user"] == actor:
                raise Denied("Self approval is prohibited", code="self_approval")
            if action in ("revoke", "cancel") and not admin and (
                    "Access.User" not in roles or row["user"] != actor):
                raise Denied("Not your record or role", code="insufficient_permissions")
            if action == "approve":
                if self.blocked(state, row["ip"], row["user"], now):
                    raise Denied("Blocked request", code="target_unavailable")
                state["grants"] = [r for r in state["grants"] if not (r["user"] == row["user"] and r["ip"] == row["ip"])]
                if sum(r["user"] == row["user"] for r in state["grants"]) >= 30:
                    raise Denied("Active grant limit reached", code="record_limit")
                state["grants"].append(self._record(row["user"], row["ip"], now, row["minutes"] * 60, approved_by=actor))
            state[kind].remove(row)
            self._write(state)
            audit(action, actor=actor, source_ip=source, target_ip=row["ip"], record_id=record_id)
