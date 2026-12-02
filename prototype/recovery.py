"""Synthetic recovery coordinator. Trusted single writer; no external actions.

Intent and backup custody must be separate from the primary database. The
witness remains the independent retained floor. A compromised common host
or simultaneous rollback of all copies is outside this reference model.
"""
import hashlib
import hmac
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from contextlib import closing

from authority_store import AuthorityStore, IntegrityError, LIMIT, canonical, mac, strict_load
from trust_boundary import receive, retain, send, sync_checkpoint, valid_tag, _valid_prepare

ID = re.compile(r"[0-9a-f]{32}")


def sha(raw):
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def read_anchor(witness):
    send(witness, {"op": "get"})
    a = receive(witness)
    if (set(a) != {"seq", "head"} or type(a["seq"]) is not int
            or a["seq"] < 1 or not valid_tag(a["head"])):
        raise IntegrityError("invalid recovery anchor")
    return a


def read_prepared(witness):
    send(witness, {"op": "prepared"})
    response = receive(witness)
    if set(response) != {"record"} or (response["record"] is not None
            and not _valid_prepare(response["record"])):
        raise IntegrityError("invalid prepared response")
    return response["record"]


def tip(store):
    s = store.snapshot()
    return {"seq": s["journal_seq"], "head": s["journal_head"]}


class Recovery:
    """Use only behind the trusted supervisor's single-writer boundary."""
    def __init__(self, store, witness, intent_path, recovery_key):
        if not isinstance(recovery_key, bytes) or len(recovery_key) < 32:
            raise ValueError("recovery key required")
        if recovery_key in (store._authority_key, store._journal_key):
            raise ValueError("distinct recovery key required")
        self.store, self.witness = store, witness
        self.path, self.key = Path(intent_path), recovery_key
        self.witness.settimeout(3)

    def _write(self, record):
        retain(self.path, {"record": record, "tag": mac(self.key, "sfii-intent-v1", record)})

    def _read(self):
        obj = strict_load(self.path.read_text(encoding="utf-8"))
        if (set(obj) != {"record", "tag"} or not valid_tag(obj["tag"])
                or not hmac.compare_digest(obj["tag"], mac(self.key, "sfii-intent-v1", obj["record"]))):
            raise IntegrityError("intent authentication failure")
        return obj["record"]

    def provision(self):
        if self.path.exists():
            raise FileExistsError(self.path)
        sync_checkpoint(self.store, self.witness)
        self._write({"status": "clean", "tip": tip(self.store)})

    def _clean(self):
        record = self._read()
        if record.get("status") != "clean":
            raise IntegrityError("unreconciled incident")
        current = tip(self.store)
        if record.get("tip") != current or read_anchor(self.witness) != current:
            raise IntegrityError("clean state divergence; recovery required")
        prepared = read_prepared(self.witness)
        if prepared is not None and (prepared["tip"]["seq"] > current["seq"]
                or not self.store.verify_checkpoint(prepared["tip"]["seq"], prepared["tip"]["head"])):
            raise IntegrityError("unreconciled prepared authority operation")
        return current

    def submit(self, request_id, raw):
        return self._run(request_id, raw, lambda callback: self.store.submit(raw, request_id=request_id))

    def transition(self, request_id, raw, signature):
        payload = canonical({"kind": "authority-transition", "raw": raw, "signature": signature})
        return self._run(request_id, payload, lambda callback: self.store.transition(
            raw, signature, request_id=request_id, before_commit=callback), authority=True, request_kind="authority-transition")

    def authorize(self, lifecycle, request_id, raw, signature, device_signature):
        from authorization import payload
        if lifecycle.store is not self.store or any(self.key in (rec["key"], rec["device_key"])
                for rec in lifecycle.identities.values()):
            raise ValueError("invalid lifecycle custody")
        body = payload(raw, signature, device_signature)
        return self._run(request_id, body, lambda callback: lifecycle.command(raw, signature,
            device_signature, request_id=request_id, before_commit=callback), authority=True, request_kind="synthetic-authorization")

    def _run(self, request_id, raw, operation, *, authority=False, request_kind="research"):
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > LIMIT:
            raise ValueError("invalid request payload")
        if not isinstance(request_id, str) or not ID.fullmatch(request_id):
            raise ValueError("invalid request id")
        pre = self._clean()
        request_hash = sha(raw)
        prior = self.store.receipt(request_id)
        if prior is not None:
            if prior["request_hash"] != request_hash or prior["request_kind"] != request_kind:
                raise IntegrityError("request identifier collision")
            return {k: v for k, v in prior.items() if k not in {"request_hash", "request_kind"}}
        record = {"status": "pending", "pre": pre, "id": request_id,
                  "request_hash": request_hash, "authority": authority, "request_kind": request_kind}
        self._write(record)
        def prepare(result):
            marker = {"pre": pre, "tip": {"seq": result["journal_seq"], "head": result["journal_head"]},
                      "id": request_id, "request_hash": request_hash}
            send(self.witness, {"op": "prepare", "record": marker})
            if receive(self.witness) != {"ok": True}:
                raise IntegrityError("authority prepare refused")
        result = operation(prepare if authority else None)
        # If any operation below fails, the pending marker survives.
        sync_checkpoint(self.store, self.witness)
        self._write({"status": "clean", "tip": tip(self.store)})
        return result

    def reconcile(self):
        """Never replay the request. Resolve from the authenticated journal."""
        record = self._read()
        if record.get("status") == "clean":
            self._clean()
            return {"status": "CLEAN"}
        if record.get("status") != "pending":
            raise IntegrityError("unknown incident state")
        pre = record["pre"]
        current = tip(self.store)
        anchor = read_anchor(self.witness)
        receipt = self.store.receipt(record["id"])
        prepared = read_prepared(self.witness)
        active_prepare = prepared is not None and prepared["tip"]["seq"] > pre["seq"]
        if active_prepare and (not record.get("authority") or prepared["pre"] != pre
                or prepared["id"] != record["id"] or prepared["request_hash"] != record["request_hash"]):
            raise IntegrityError("prepared intent mismatch")
        if receipt is None:
            if active_prepare:
                if current != pre or anchor != pre:
                    raise IntegrityError("prepared history divergence")
                # The witness observed the intended next tip before commit, not
                # the commit itself. Neither abort nor replay is safe to infer.
                return {"status": "INDETERMINATE_PREPARED", "basis": "witnessed_precommit_tip"}
            if current != pre or anchor != pre:
                raise IntegrityError("missing receipt with divergent history")
            # Absence is established only within retained authenticated history.
            # A commit removed before any independent acknowledgement cannot be
            # distinguished from a precommit crash. Never replay automatically.
            result = {"status": "NOT_COMMITTED", "basis": "retained_history_only"}
        else:
            if record.get("authority") and (not active_prepare or prepared["tip"] != current):
                raise IntegrityError("missing or divergent authority prepare")
            if (receipt["request_hash"] != record["request_hash"]
                    or receipt["request_kind"] != record.get("request_kind", "research")
                    or receipt["journal_seq"] != pre["seq"] + 1
                    or current != {"seq": receipt["journal_seq"], "head": receipt["journal_head"]}
                    or not self.store.verify_checkpoint(pre["seq"], pre["head"])
                    or anchor not in (pre, current)):
                raise IntegrityError("ambiguous receipt history")
            result = {"status": "COMMITTED", "receipt": receipt}
        sync_checkpoint(self.store, self.witness)
        self._write({"status": "clean", "tip": current})
        return result

    def backup(self, directory):
        """Create a verified SQLite snapshot plus authenticated manifest.
        The directory represents separate synthetic custody; no off-host claim.
        """
        anchor = self._clean()
        directory = Path(directory)
        directory.mkdir(mode=0o700, exist_ok=False)
        dest = directory / "authority.sqlite"
        with closing(sqlite3.connect(self.store._path)) as source, closing(sqlite3.connect(dest)) as target:
            source.backup(target)
        dest.chmod(0o600)
        with dest.open("rb") as handle:
            os.fsync(handle.fileno())
        clone = self._clone(dest)
        if tip(clone) != anchor:
            raise IntegrityError("backup changed during capture")
        manifest = {"anchor": anchor, "file_hash": hashlib.sha256(dest.read_bytes()).hexdigest()}
        retain(directory / "manifest.json", {"record": manifest,
               "tag": mac(self.key, "sfii-backup-v1", manifest)})
        return anchor

    def _clone(self, path):
        return AuthorityStore(path, authority_key=self.store._authority_key,
                              journal_key=self.store._journal_key,
                              policy_version=self.store._policy)

    def restore(self, directory):
        """Restore only to a missing primary at the exact independent floor.
        Never overwrite an existing DB, or restore while an incident is pending.
        """
        record = self._read()
        if record.get("status") != "clean":
            raise IntegrityError("pending incident prevents backup restoration")
        anchor = read_anchor(self.witness)
        if record.get("tip") != anchor:
            raise IntegrityError("intent/witness divergence")
        prepared = read_prepared(self.witness)
        if prepared is not None and prepared["tip"]["seq"] > anchor["seq"]:
            raise IntegrityError("unreconciled prepared authority operation")
        path = Path(self.store._path)
        if any(Path(str(path) + suffix).exists() for suffix in ("", "-wal", "-shm", "-journal")):
            raise IntegrityError("restore destination must be absent")
        directory = Path(directory)
        manifest = strict_load((directory / "manifest.json").read_text(encoding="utf-8"))
        data = (directory / "authority.sqlite").read_bytes()
        if set(manifest) != {"record", "tag"} or not isinstance(manifest["record"], dict):
            raise IntegrityError("malformed backup manifest")
        m = manifest["record"]
        if (set(m) != {"anchor", "file_hash"} or not valid_tag(manifest["tag"])
                or not hmac.compare_digest(manifest["tag"], mac(self.key, "sfii-backup-v1", m))
                or m.get("anchor") != anchor
                or m.get("file_hash") != hashlib.sha256(data).hexdigest()):
            raise IntegrityError("backup authentication or freshness failure")
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".restore-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if tip(self._clone(tmp)) != anchor:
                raise IntegrityError("backup journal mismatch")
            # link is atomic and refuses an existing destination.
            os.link(tmp, path)
            dfd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            os.unlink(tmp)
        return anchor
