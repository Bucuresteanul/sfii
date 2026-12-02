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


def read_prepared(witness, *, original=False):
    send(witness, {"op": "original_prepare" if original else "prepared"})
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

    def govern(self, lifecycle, request_id, raw, signatures):
        from cryptographic_authority import PublicAuthorization
        if not isinstance(lifecycle, PublicAuthorization) or lifecycle.store is not self.store:
            raise ValueError("public authority required")
        body = canonical({"kind": "credential-change", "raw": raw, "signatures": signatures})
        return self._run(request_id, body, lambda callback: lifecycle.change_credentials(
            raw, signatures, request_id=request_id, before_commit=callback),
            authority=True, request_kind="credential-change")

    def constitutional(self, authority, request_id, raw, signatures):
        from constitutional import ConstitutionalAuthority
        if not isinstance(authority, ConstitutionalAuthority) or authority.store is not self.store:
            raise ValueError("constitutional authority required")
        body = canonical({"kind": "constitutional", "raw": raw, "signatures": signatures})
        return self._run(request_id, body, lambda callback: authority.constitutional(
            raw, signatures, request_id=request_id, before_commit=callback),
            authority=True, request_kind="constitutional")

    def _run(self, request_id, raw, operation, *, authority=False, request_kind="research"):
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > LIMIT:
            raise ValueError("invalid request payload")
        if not isinstance(request_id, str) or not ID.fullmatch(request_id):
            raise ValueError("invalid request id")
        pre = self._clean()
        request_hash = sha(raw)
        if any(i["id"] == request_id for i in self.store.snapshot()["envelope"].get("abandoned_requests", [])):
            raise IntegrityError("request permanently quarantined")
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
        if record.get("status") == "resolving":
            return self._reconcile_resolution(record)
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

    def _reconcile_resolution(self, record):
        current = tip(self.store)
        anchor = read_anchor(self.witness)
        original = read_prepared(self.witness, original=True)
        effective = read_prepared(self.witness)
        if original != record["original"]:
            raise IntegrityError("original prepare missing")
        receipt = self.store.receipt(record["id"])
        if receipt is None:
            if current != original["pre"] or anchor != original["pre"]:
                raise IntegrityError("resolution history divergence")
            return {"status": "INDETERMINATE_RESOLUTION"}
        expected = {"pre": original["pre"], "tip": current, "id": record["id"],
                    "request_hash": record["request_hash"]}
        if (effective != expected or current != {"seq": receipt["journal_seq"], "head": receipt["journal_head"]}
                or receipt["request_hash"] != record["request_hash"]
                or receipt["request_kind"] != "incident-resolution" or not receipt["accepted"]
                or receipt["reason"] != "UNCERTAIN_QUARANTINED"
                or anchor not in (original["pre"], current)
                or not self.store.verify_checkpoint(original["pre"]["seq"], original["pre"]["head"])):
            raise IntegrityError("resolution receipt divergence")
        sync_checkpoint(self.store, self.witness)
        self._write({"status": "clean", "tip": current})
        return {"status": "QUARANTINED", "receipt": receipt}

    def resolve_indeterminate(self, lifecycle, request_id, raw, signatures):
        """Explicit dual-approved quarantine, never a replay or claim of abort."""
        from cryptographic_authority import PublicAuthorization
        from constitutional import ConstitutionalAuthority, root_signatures, freeze
        import copy
        if (not isinstance(lifecycle, PublicAuthorization) or lifecycle.store is not self.store
                or not isinstance(request_id, str) or not ID.fullmatch(request_id)):
            raise ValueError("public authority and fresh request ID required")
        body = canonical({"kind": "incident-resolution", "raw": raw, "signatures": signatures})
        if len(body.encode()) > LIMIT:
            raise ValueError("resolution too large")
        record = self._read()
        original = read_prepared(self.witness, original=True)
        if record.get("status") == "pending":
            if (self.reconcile()["status"] != "INDETERMINATE_PREPARED"
                    or original is None or original["id"] != record["id"]):
                raise IntegrityError("no indeterminate prepared operation")
            old_kind = record["request_kind"]
        elif record.get("status") == "resolving":
            if (record["id"] != request_id or record["request_hash"] != sha(body)
                    or original != record["original"]):
                raise IntegrityError("resolution retry differs from retained intent")
            old_kind = record["original_kind"]
            existing = self._reconcile_resolution(record)
            if existing["status"] == "QUARANTINED":
                return existing
        else:
            raise IntegrityError("no incident to resolve")
        if (original is None or original["id"] == request_id
                or tip(self.store) != original["pre"] or read_anchor(self.witness) != original["pre"]
                or self.store.receipt(request_id) is not None
                or self.store.receipt(original["id"]) is not None):
            raise IntegrityError("incident state or ID conflict")
        cmd = strict_load(raw)
        root_mode = "root_hash" in cmd
        def allowed(version, envelope):
            fields = {"op", "original", "version", "decision_id", "state_hash",
                      "policy", "registry_hash", "request_id", "issued_at"}
            if root_mode:
                if (not isinstance(lifecycle, ConstitutionalAuthority)
                        or set(cmd) != fields | {"root_hash"}
                        or not lifecycle.root_bound(cmd, envelope, version, request_id)
                        or not root_signatures(lifecycle.root, "root-incident-resolution", cmd, signatures)):
                    return False
            elif (set(cmd) != fields or old_kind == "constitutional"
                    or not lifecycle._registry_allowed(envelope)
                    or not lifecycle.bound(cmd, envelope, version, request_id)
                    or not lifecycle.dual("incident-resolution", cmd, signatures)):
                return False
            return (cmd["op"] == "QUARANTINE_UNCERTAIN" and cmd["original"] == original
                    and envelope.get("synthetic") is True and envelope["decision_class"] == "D3"
                    and envelope["execution_policy"]["enabled"] is False
                    and not any(i["id"] == request_id for i in envelope.get("abandoned_requests", [])))
        snap = self.store.snapshot()
        if not allowed(snap["version"], snap["envelope"]):
            raise IntegrityError("resolution authorization denied")
        resolving = {"status": "resolving", "id": request_id, "request_hash": sha(body),
                     "original": original, "original_kind": old_kind}
        self._write(resolving)
        def evaluate(version, envelope):
            if not allowed(version, envelope):
                raise IntegrityError("resolution binding changed")
            out = copy.deepcopy(envelope)
            out.setdefault("abandoned_requests", []).append({
                "id": original["id"], "prepared": original["tip"], "request_hash": original["request_hash"],
                "resolution_hash": sha(body), "outcome": "UNKNOWN_QUARANTINED"})
            cycle = out.get("authorization_lifecycle")
            if cycle is not None:
                cycle["state"] = "invalidated"
                cycle["invalidated_by"] = "INCIDENT_QUARANTINE"
                cycle["last_time"] = max(cycle["last_time"], cmd["issued_at"])
            # Unknown credential mutation could have revoked a credential.
            # Do not silently restore its authority from an older copy.
            if root_mode or old_kind == "constitutional":
                out = freeze(out, int(lifecycle.clock()))
            elif old_kind == "credential-change":
                for role in out["credential_registry"]["roles"].values():
                    role["revoked"] = True
                out["credential_registry"]["epoch"] += 1
            if len(canonical(out).encode()) > LIMIT:
                raise IntegrityError("resolution state limit")
            return out, "UNCERTAIN_QUARANTINED"
        def prepare(result):
            replacement = {"pre": original["pre"], "tip": {"seq": result["journal_seq"],
                           "head": result["journal_head"]}, "id": request_id, "request_hash": sha(body)}
            send(self.witness, {"op": "resolve_prepare", "record": {
                "original": original, "replacement": replacement}})
            if receive(self.witness) != {"ok": True}:
                raise IntegrityError("witness refused quarantine")
        self.store._apply(evaluate, body, request_id, prepare, "incident-resolution")
        return self._reconcile_resolution(resolving)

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
