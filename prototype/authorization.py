"""Synthetic D3 readiness only. No capability, execution or real identity proof.

The trusted host supplies the identity registry, independent fixture credentials,
device credentials and clock. HMAC models authenticated channels; the verifier
knows the keys, so this is not independently held asymmetric human signatures.
"""
import copy
import hashlib
import hmac
import re
import time

from authority_store import IntegrityError, LIMIT, canonical, digest, mac, strict_load

ACTIVE = {"cooling_off", "ready"}
TERMINAL = {"invalidated", "revoked", "expired"}
ID = re.compile(r"[0-9a-f]{32}")


def content_hash(envelope):
    return digest({k: v for k, v in envelope.items() if k != "authorization_lifecycle"})


def invalidate_on_research(proposal):
    result = copy.deepcopy(proposal)
    cycle = result["authorization_lifecycle"]
    if cycle["state"] in ACTIVE:
        cycle["state"] = "invalidated"
        cycle["invalidated_by"] = "RESEARCH_CHANGE"
    return result


def payload(raw, signature, device_signature):
    return canonical({"kind": "synthetic-authorization", "raw": raw,
                      "signature": signature, "device_signature": device_signature})


class Authorization:
    """Trusted-only adapter over the existing authenticated AuthorityStore."""
    def __init__(self, store, identities, *, cooling_seconds, max_ttl, clock=None):
        if (type(cooling_seconds) is not int or type(max_ttl) is not int
                or not 0 < cooling_seconds < max_ttl <= 86400 * 30):
            raise ValueError("invalid synthetic timing policy")
        if not isinstance(identities, dict) or set(identities) != {"primary", "secondary"}:
            raise ValueError("two identity roles required")
        records = {}
        keys = [store._authority_key, store._journal_key]
        for role, record in identities.items():
            if set(record) != {"id", "role", "key", "device_key"}:
                raise ValueError("invalid identity record")
            if not all(isinstance(record[k], str) and record[k].strip() for k in ("id", "role")):
                raise ValueError("invalid identity")
            for k in ("key", "device_key"):
                v = record[k]
                if not isinstance(v, bytes) or len(v) < 32 or v in keys:
                    raise ValueError("distinct credentials required")
                keys.append(v)
            records[role] = dict(record)
        if records["primary"]["id"] == records["secondary"]["id"] or records["primary"]["role"] == records["secondary"]["role"]:
            raise ValueError("distinct identities and roles required")
        self.store, self.identities = store, records
        self.cooling_seconds, self.max_ttl = cooling_seconds, max_ttl
        self.clock = clock or time.time
        self.config_hash = digest({"cooling": cooling_seconds, "ttl": max_ttl,
            "identities": {role: {"id": rec["id"], "role": rec["role"],
                "key_hash": hashlib.sha256(rec["key"]).hexdigest(),
                "device_hash": hashlib.sha256(rec["device_key"]).hexdigest()}
                for role, rec in records.items()}})

    def command(self, raw, signature, device_signature, *, request_id, before_commit=None):
        body = payload(raw, signature, device_signature)
        if (not isinstance(request_id, str) or not ID.fullmatch(request_id)
                or len(body.encode()) > LIMIT):
            raise ValueError("invalid authority request")
        def evaluate(version, envelope):
            try:
                if not self._registry_allowed(envelope):
                    return None, "CREDENTIAL_REGISTRY_MISMATCH"
                cmd = strict_load(raw)
                if set(cmd) != self._command_fields():
                    return None, "MALFORMED_AUTHORIZATION"
                actor = cmd["actor"]
                if not isinstance(actor, str) or actor not in self.identities:
                    return None, "UNKNOWN_ROLE"
                identity = self.identities[actor]
                if not self._verify(identity["key"], "sfii-auth-v1", cmd, signature):
                    return None, "BAD_IDENTITY"
                if not self._verify(identity["device_key"], "sfii-device-v1", cmd, device_signature):
                    return None, "BAD_DEVICE"
                if not self._command_config(cmd):
                    return None, "CREDENTIAL_REGISTRY_MISMATCH"
                if cmd["request_id"] != request_id:
                    return None, "REQUEST_ID_MISMATCH"
                if (type(cmd["version"]) is not int or cmd["version"] != version
                        or cmd["decision_id"] != envelope["decision_id"]
                        or cmd["state_hash"] != digest(envelope)
                        or cmd["policy"] != self.store._policy):
                    return None, "STALE_OR_WRONG_BINDING"
                if (envelope.get("synthetic") is not True or envelope["decision_class"] != "D3"
                        or envelope["execution_policy"]["enabled"] is not False
                        or envelope["status"] != "review"):
                    return None, "SYNTHETIC_D3_REVIEW_ONLY"
                authority = envelope["authority"]
                if (authority["primary_role"] != self.identities["primary"]["role"]
                        or authority.get("required_secondary_roles") != [self.identities["secondary"]["role"]]):
                    return None, "ROLE_POLICY_MISMATCH"
                now = int(self.clock())
                if now < 0 or now < envelope.get("constitutional_time", 0):
                    return None, "CLOCK_INVALID"
                if (type(cmd["issued_at"]) is not int or not now - 30 <= cmd["issued_at"] <= now):
                    return None, "STALE_COMMAND_TIME"
                op, data = cmd["op"], cmd["body"]
                if not isinstance(data, dict):
                    return None, "MALFORMED_AUTHORIZATION"
                cycle = envelope.get("authorization_lifecycle")
                if cycle is not None and (now < cycle["last_time"] or (cycle["config"] != self.config_hash
                        and not (op == "start" and cycle["state"] == "invalidated" and self._allows_rotated_cycle()))):
                    return None, "CLOCK_OR_CONFIG_CHANGED"
                if op == "start":
                    if actor != "primary" or (cycle and cycle["state"] not in TERMINAL):
                        return None, "START_DENIED"
                    if set(data) != {"cycle_id", "action", "expires_at"}:
                        return None, "MALFORMED_AUTHORIZATION"
                    action = data["action"]
                    if (not isinstance(data["cycle_id"], str) or not ID.fullmatch(data["cycle_id"])
                            or (cycle and data["cycle_id"] == cycle["id"])
                            or not self._valid_action(action)
                            or type(data["expires_at"]) is not int
                            or not now + self.cooling_seconds < data["expires_at"] <= now + self.max_ttl):
                        return None, "INVALID_SCOPE_OR_TIME"
                    if self._severe(envelope):
                        return None, "UNRESOLVED_DISSENT"
                    replacement = copy.deepcopy(envelope)
                    replacement["authorization_lifecycle"] = {
                        "id": data["cycle_id"], "state": "cooling_off",
                        "config": self.config_hash, "content_hash": content_hash(envelope),
                        "action": copy.deepcopy(action), "action_hash": digest(action),
                        "started_at": now, "cooling_until": now + self.cooling_seconds,
                        "expires_at": data["expires_at"], "last_time": now,
                        "primary": identity["id"], "primary_command_hash": digest(cmd)}
                    return self._bounded(replacement, "PRIMARY_RECORDED")
                if cycle is None or cycle["state"] not in ACTIVE:
                    return None, "NO_ACTIVE_CYCLE"
                if set(data) != {"cycle_id", "action"} or data["cycle_id"] != cycle["id"]:
                    return None, "WRONG_CYCLE"
                if not self._valid_action(data["action"]) or digest(data["action"]) != cycle["action_hash"]:
                    return None, "ACTION_MISMATCH"
                if content_hash(envelope) != cycle["content_hash"]:
                    return None, "CONTENT_CHANGED"
                if op not in {"confirm", "assess", "revoke"}:
                    return None, "UNKNOWN_OPERATION"
                replacement = copy.deepcopy(envelope)
                out = replacement["authorization_lifecycle"]
                out["last_time"] = now
                if op == "revoke":
                    out["state"] = "revoked"
                    out["revoked_by"] = identity["id"]
                    return self._bounded(replacement, "REVOKED")
                if now >= cycle["expires_at"]:
                    out["state"] = "expired"
                    return self._bounded(replacement, "EXPIRED_NO_AUTHORITY")
                if self._severe(envelope):
                    return None, "UNRESOLVED_DISSENT"
                if op == "confirm":
                    if actor != "secondary" or cycle["state"] != "cooling_off":
                        return None, "SECOND_HUMAN_REQUIRED"
                    if now < cycle["cooling_until"] or cmd["issued_at"] < cycle["cooling_until"]:
                        return None, "COOLING_OFF"
                    out["secondary"] = identity["id"]
                    out["secondary_command_hash"] = digest(cmd)
                    out["state"] = "ready"
                    return self._bounded(replacement, "SYNTHETIC_READY_NO_EXECUTION")
                if op == "assess" and actor == "primary" and cycle["state"] == "ready":
                    return self._bounded(replacement, "SYNTHETIC_READY_NO_EXECUTION")
                return None, "NOT_READY"
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
                return None, "MALFORMED_AUTHORIZATION"
        return self.store._apply(evaluate, body, request_id, before_commit, "synthetic-authorization")

    def _command_fields(self):
        return {"op", "actor", "decision_id", "version", "state_hash", "policy", "body", "request_id", "issued_at"}

    def _command_config(self, cmd):
        return True

    def _registry_allowed(self, envelope):
        return "credential_registry" not in envelope

    def _allows_rotated_cycle(self):
        return False

    @staticmethod
    def _verify(key, domain, cmd, signature):
        return (isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{64}", signature)
                and hmac.compare_digest(signature, mac(key, domain, cmd)))

    @staticmethod
    def _valid_action(action):
        return (isinstance(action, dict) and set(action) == {"target", "parameters"}
                and isinstance(action["target"], str) and bool(action["target"].strip())
                and isinstance(action["parameters"], dict)
                and len(canonical(action).encode()) <= 8192)

    @staticmethod
    def _severe(envelope):
        return any(d["severity"] in {"high", "critical"} and d.get("resolved") is not True
                   for d in envelope["dissent"])

    @staticmethod
    def _bounded(envelope, reason):
        if len(canonical(envelope).encode()) > LIMIT:
            return None, "STATE_LIMIT"
        return envelope, reason
