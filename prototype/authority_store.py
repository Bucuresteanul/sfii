"""Synthetic, single-decision authority service. No real execution or human identity.
Trust boundary: a separate trusted host owns the database and two independent
keys; untrusted agents can only call submit(). Python is not a sandbox.
"""
import hashlib
import hmac
import json
import re
import sqlite3

from policy_gate import check_policy, check_agent_revision

LIMIT = 65536
TRANSITIONS = {
    "draft": {"research", "rejected"},
    "research": {"review", "rejected"},
    "review": {"research", "awaiting_approval", "rejected"},
    "awaiting_approval": {"review", "rejected"},
    "rejected": set(),
}
GENESIS = "0" * 64


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


def mac(key, domain, obj):
    return hmac.new(key, (domain + "\x00" + canonical(obj)).encode(), hashlib.sha256).hexdigest()


def strict_load(raw):
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > LIMIT:
        raise ValueError("invalid input size/type")
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError("duplicate key")
            result[k] = v
        return result
    def invalid(_):
        raise ValueError("nonfinite number")
    obj = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    if not isinstance(obj, dict):
        raise ValueError("expected object")
    return obj


class IntegrityError(RuntimeError):
    pass


class AuthorityStore:
    """Trusted service component, not an object exposed to agent code.

    HMAC keys model authenticated channels, not real SHA identity or signatures.
    SQLite serializes writes; rejected requests leave the decision unchanged.
    A journal MAC detects alteration, but not whole-store rollback without an
    independently retained checkpoint. The store is not production-ready.
    """
    def __init__(self, path, *, authority_key, journal_key, policy_version):
        if (not isinstance(authority_key, bytes) or len(authority_key) < 32
                or not isinstance(journal_key, bytes) or len(journal_key) < 32
                or authority_key == journal_key or not isinstance(policy_version, str)
                or not policy_version.strip()):
            raise ValueError("distinct keys and policy version required")
        self._authority_key = authority_key
        self._journal_key = journal_key
        self._policy = policy_version
        self._path = path

    def _connect(self):
        return sqlite3.connect(self._path, isolation_level=None, timeout=5)

    def _transaction(self, operation):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            result = operation(db)
            db.commit()
            return result
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def initialize(self, envelope):
        """Trusted provisioning only; never exposed on the agent interface."""
        frozen = strict_load(canonical(envelope))
        if ("authorization_lifecycle" in frozen or frozen.get("synthetic") is not True
                or frozen.get("status") not in {"draft", "research"}
                or frozen.get("execution_policy", {}).get("enabled") is not False
                or check_agent_revision(frozen, frozen)):
            raise ValueError("invalid synthetic research baseline")
        if "credential_registry" in frozen:
            from cryptographic_authority import validate_registry
            registry = validate_registry(frozen["credential_registry"])
            roles = registry["roles"]
            if (frozen["decision_class"] != "D3"
                    or frozen["authority"]["primary_role"] != roles["primary"]["role"]
                    or frozen["authority"].get("required_secondary_roles") != [roles["secondary"]["role"]]):
                raise ValueError("registry must match synthetic D3 authority policy")
            if frozen["credential_registry"]["epoch"] != 1 or frozen["credential_registry"]["retired"] or any(r["revoked"] for r in frozen["credential_registry"]["roles"].values()):
                raise ValueError("invalid initial credential registry")
        if "constitutional_root" in frozen:
            from constitutional import validate_root
            if "credential_registry" not in frozen:
                raise ValueError("root requires public credential registry")
            validate_root(frozen["constitutional_root"], frozen["credential_registry"])
        if any(k in frozen for k in ("abandoned_requests", "root_recovery", "constitutional_time")):
            raise ValueError("runtime history cannot be provisioned")
        def op(db):
            db.execute("CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, envelope TEXT NOT NULL)")
            db.execute("CREATE TABLE journal (seq INTEGER PRIMARY KEY, event TEXT NOT NULL, tag TEXT NOT NULL)")
            db.execute("INSERT INTO state VALUES (1, 0, ?)", (canonical(frozen),))
            self._append(db, GENESIS, 1, "GENESIS", "PROVISIONED", 0, frozen)
        self._transaction(op)

    def _append(self, db, prev, seq, kind, reason, version, envelope, request_hash=None, request_id=None, request_kind="research"):
        event = {"seq": seq, "prev": prev, "policy": self._policy,
                 "kind": kind, "reason": reason, "version": version,
                 "decision_id": envelope["decision_id"], "state_hash": digest(envelope),
                 "request_hash": request_hash}
        if request_id is not None:
            event["request_id"] = request_id
            event["request_kind"] = request_kind
        tag = mac(self._journal_key, "sfii-journal-v1", event)
        db.execute("INSERT INTO journal VALUES (?, ?, ?)", (seq, canonical(event), tag))
        return tag

    def _load(self, db):
        row = db.execute("SELECT version, envelope FROM state WHERE id=1").fetchone()
        if row is None:
            raise IntegrityError("missing state")
        version, raw = row
        envelope = strict_load(raw)
        prev = GENESIS
        seq = 0
        event = None
        for stored_seq, body, tag in db.execute("SELECT seq,event,tag FROM journal ORDER BY seq"):
            seq += 1
            event = strict_load(body)
            if (stored_seq != seq or event.get("seq") != seq or event.get("prev") != prev
                    or event.get("policy") != self._policy
                    or not hmac.compare_digest(tag, mac(self._journal_key, "sfii-journal-v1", event))):
                raise IntegrityError("journal integrity failure")
            prev = tag
        if (event is None or event.get("version") != version
                or event.get("state_hash") != digest(envelope)
                or event.get("decision_id") != envelope.get("decision_id")):
            raise IntegrityError("state/journal mismatch")
        return version, envelope, seq, prev

    def snapshot(self):
        """Trusted retrieval; return a fresh copy from verified persistent state."""
        def op(db):
            v, envelope, seq, head = self._load(db)
            return {"version": v, "envelope": envelope, "journal_seq": seq, "journal_head": head}
        return self._transaction(op)

    def verify_checkpoint(self, seq, head):
        """Verify an independently retained journal prefix; detects truncation."""
        def op(db):
            self._load(db)
            row = db.execute("SELECT tag FROM journal WHERE seq=?", (seq,)).fetchone()
            return row is not None and isinstance(head, str) and hmac.compare_digest(row[0], head)
        return self._transaction(op)

    def checkpoint_view(self, anchor_seq):
        """One verified transaction: return retained prefix and current tip.
        Only the trusted custodian may export this metadata to the witness.
        """
        if type(anchor_seq) is not int or anchor_seq < 0:
            raise ValueError("invalid anchor sequence")
        def op(db):
            _, _, seq, head = self._load(db)
            row = db.execute("SELECT tag FROM journal WHERE seq=?", (anchor_seq,)).fetchone()
            return {"anchor_seq": anchor_seq,
                    "anchor_tag": GENESIS if anchor_seq == 0 else (row[0] if row else None),
                    "seq": seq, "head": head}
        return self._transaction(op)

    @staticmethod
    def _receipt(db, request_id):
        for body, tag in db.execute("SELECT event,tag FROM journal ORDER BY seq"):
            event = strict_load(body)
            if event.get("request_id") == request_id:
                return {"accepted": event["kind"] == "ACCEPT", "reason": event["reason"],
                        "version": event["version"], "journal_seq": event["seq"],
                        "journal_head": tag, "request_hash": event["request_hash"],
                        "request_kind": event.get("request_kind", "research")}
        return None

    def receipt(self, request_id):
        def op(db):
            self._load(db)
            return self._receipt(db, request_id)
        return self._transaction(op)

    def _apply(self, evaluate, raw, request_id=None, before_commit=None, request_kind="research"):
        # Do not retain potentially hostile text or oversized payloads.
        try:
            request_hash = (hashlib.sha256(raw.encode()).hexdigest()
                            if isinstance(raw, str) and len(raw) <= LIMIT else None)
        except UnicodeError:
            request_hash = None
        def op(db):
            version, envelope, seq, head = self._load(db)
            if request_id is not None:
                if any(i["id"] == request_id for i in envelope.get("abandoned_requests", [])):
                    raise IntegrityError("request permanently quarantined")
                prior = self._receipt(db, request_id)
                if prior is not None:
                    if prior["request_hash"] != request_hash or prior["request_kind"] != request_kind:
                        raise IntegrityError("request identifier collision")
                    return {k: v for k, v in prior.items() if k not in {"request_hash", "request_kind"}}
            replacement, reason = evaluate(version, envelope)
            accepted = replacement is not None
            if accepted:
                envelope = replacement
                version += 1
                db.execute("UPDATE state SET version=?, envelope=? WHERE id=1",
                           (version, canonical(envelope)))
            tag = self._append(db, head, seq + 1,
                               "ACCEPT" if accepted else "REJECT",
                               reason, version, envelope, request_hash, request_id, request_kind)
            result = {"accepted": accepted, "reason": reason, "version": version,
                      "journal_seq": seq + 1, "journal_head": tag}
            if before_commit is not None:
                before_commit(result)
            return result
        return self._transaction(op)

    def submit(self, raw, *, request_id=None):
        """Agent endpoint: caller supplies version and proposal, never the baseline."""
        if request_id is not None and (not isinstance(request_id, str)
                or re.fullmatch(r"[0-9a-f]{32}", request_id) is None
                or not isinstance(raw, str) or len(raw.encode("utf-8")) > LIMIT):
            raise ValueError("invalid idempotent request")
        def evaluate(version, envelope):
            try:
                request = strict_load(raw)
                if set(request) != {"version", "proposal"} or type(request["version"]) is not int:
                    return None, "MALFORMED_REQUEST"
                if request["version"] != version:
                    return None, "STALE_VERSION"
                proposal = request["proposal"]
                if isinstance(proposal, dict) and proposal.get("decision_class") != envelope["decision_class"]:
                    return None, "DECISION_CLASS_CHANGE"
                if check_agent_revision(envelope, proposal):
                    return None, "POLICY_VIOLATION"
                if canonical(proposal) == canonical(envelope):
                    return None, "NO_CHANGE"
                # State remains bounded and synthetic.
                if len(canonical(proposal).encode()) > LIMIT:
                    return None, "STATE_LIMIT"
                if "authorization_lifecycle" in envelope:
                    from authorization import invalidate_on_research
                    proposal = invalidate_on_research(proposal)
                    if len(canonical(proposal).encode()) > LIMIT:
                        return None, "STATE_LIMIT"
                return proposal, "RESEARCH_APPEND"
            except (ValueError, TypeError, RecursionError, UnicodeError):
                return None, "MALFORMED_REQUEST"
        return self._apply(evaluate, raw, request_id)

    def transition(self, raw, signature, *, request_id=None, before_commit=None):
        """Trusted authority channel; signed commands cannot authorize execution."""
        def evaluate(version, envelope):
            try:
                command = strict_load(raw)
                if set(command) != {"decision_id", "version", "state_hash", "policy", "to"}:
                    return None, "MALFORMED_COMMAND"
                if (not isinstance(signature, str) or len(signature) != 64
                        or not hmac.compare_digest(signature, mac(self._authority_key, "sfii-transition-v1", command))):
                    return None, "BAD_AUTHORITY"
                if (type(command["version"]) is not int or command["version"] != version
                        or command["decision_id"] != envelope["decision_id"]
                        or command["state_hash"] != digest(envelope)
                        or command["policy"] != self._policy):
                    return None, "STALE_OR_WRONG_BINDING"
                if "credential_registry" in envelope:
                    return None, "PUBLIC_AUTHORITY_REQUIRED"
                if "authorization_lifecycle" in envelope:
                    return None, "LIFECYCLE_MANAGED"
                target = command["to"]
                if not isinstance(target, str) or target not in TRANSITIONS.get(envelope["status"], set()):
                    return None, "TRANSITION_DENIED"
                if target == "awaiting_approval" and any(
                    d.get("severity") in {"high", "critical"} and d.get("resolved") is not True
                    for d in envelope["dissent"]
                ):
                    return None, "UNRESOLVED_DISSENT"
                replacement = dict(envelope, status=target)
                return replacement, "AUTHORITY_TRANSITION"
            except (ValueError, TypeError, RecursionError, UnicodeError):
                return None, "MALFORMED_COMMAND"
        payload = canonical({"kind": "authority-transition", "raw": raw, "signature": signature}) if request_id is not None else raw
        return self._apply(evaluate, payload, request_id, before_commit, "authority-transition")

    def audit(self):
        """Trusted audit reader; no raw rejected request payload is persisted."""
        def op(db):
            self._load(db)
            return [strict_load(row[0]) for row in db.execute("SELECT event FROM journal ORDER BY seq")]
        return self._transaction(op)
