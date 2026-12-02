"""Synthetic constitutional resilience; no execution or root self-amendment."""
import copy
from authority_store import IntegrityError, LIMIT, canonical, digest, strict_load
from authorization import ID
from cryptographic_authority import PUBLIC, PublicAuthorization, validate_registry, verify

THRESHOLD = 3
ROOT_COUNT = 4
ROOT_DELAY = 120
ROOT_TTL = 900


def validate_root(root, registry):
    if (not isinstance(root, dict) or set(root) != {"members", "threshold", "delay", "ttl"}
            or root["threshold"] != THRESHOLD or root["delay"] != ROOT_DELAY
            or root["ttl"] != ROOT_TTL or not isinstance(root["members"], dict)
            or len(root["members"]) != ROOT_COUNT):
        raise ValueError("invalid immutable root")
    forbidden = set(registry["retired"])
    identities = {r["id"] for r in registry["roles"].values()}
    for record in registry["roles"].values():
        forbidden.update((record["key"], record["device_key"]))
    for member, key in root["members"].items():
        if (not isinstance(member, str) or not member.strip() or member in identities
                or not isinstance(key, str) or not PUBLIC.fullmatch(key) or key in forbidden):
            raise ValueError("root must be separate from operational roles")
        forbidden.add(key)
    return copy.deepcopy(root)


def root_signatures(root, domain, cmd, signatures, threshold=THRESHOLD):
    if (not isinstance(signatures, dict) or not threshold <= len(signatures) <= ROOT_COUNT
            or not set(signatures) <= set(root["members"])):
        return False
    return all(verify(bytes.fromhex(root["members"][member]), domain, cmd, sig)
               for member, sig in signatures.items())


def freeze(envelope, now):
    out = copy.deepcopy(envelope)
    for role in out["credential_registry"]["roles"].values():
        role["revoked"] = True
    out["credential_registry"]["epoch"] += 1
    out["constitutional_time"] = max(out.get("constitutional_time", 0), now)
    cycle = out.get("authorization_lifecycle")
    if cycle:
        cycle["state"] = "invalidated"
        cycle["invalidated_by"] = "CONSTITUTIONAL_FREEZE"
        cycle["last_time"] = max(cycle["last_time"], now)
    if out.get("root_recovery") and out["root_recovery"]["state"] == "pending":
        # A prospective credential recovery might have committed before a crash.
        # Never reuse the pending replacement keys after cancellation/quarantine.
        retired = out["credential_registry"]["retired"]
        for pair in out["root_recovery"]["keys"].values():
            retired.extend(k for k in pair.values() if k not in retired)
        out["root_recovery"]["state"] = "cancelled"
        out["root_recovery"]["last_time"] = max(out["root_recovery"]["last_time"], now)
    return out


class ConstitutionalAuthority(PublicAuthorization):
    """Root is immutable, pre-provisioned and separate; operational keys cannot amend it."""
    def __init__(self, store, *, clock=None):
        super().__init__(store, clock=clock)
        self.root = validate_root(store.snapshot()["envelope"]["constitutional_root"], self.registry)

    def root_bound(self, cmd, envelope, version, request_id):
        return (envelope.get("constitutional_root") == self.root
                and envelope.get("credential_registry") == self.registry
                and cmd["root_hash"] == digest(self.root)
                and self.bound(cmd, envelope, version, request_id)
                and envelope.get("synthetic") is True
                and envelope["decision_class"] == "D3"
                and envelope["execution_policy"]["enabled"] is False
                and int(self.clock()) >= envelope.get("constitutional_time", 0)
                and (not envelope.get("root_recovery")
                     or int(self.clock()) >= envelope["root_recovery"]["last_time"]))

    def emergency_signature(self, cmd, signatures):
        if root_signatures(self.root, "emergency-freeze", cmd, signatures, 1):
            return True
        if not isinstance(signatures, dict) or set(signatures) != {"role", "identity", "device"}:
            return False
        role = signatures["role"]
        if not isinstance(role, str) or role not in self.registry["roles"]:
            return False
        rec = self.registry["roles"][role]
        return (not rec["revoked"]
                and verify(bytes.fromhex(rec["key"]), "emergency-freeze:identity", cmd, signatures["identity"])
                and verify(bytes.fromhex(rec["device_key"]), "emergency-freeze:device", cmd, signatures["device"]))

    def replacement(self, keys, proofs, cmd):
        if not isinstance(keys, dict) or set(keys) != {"primary", "secondary"}:
            raise ValueError("both operational roles must be replaced")
        if not isinstance(proofs, dict) or set(proofs) != set(keys):
            raise ValueError("replacement possession required")
        registry = copy.deepcopy(self.registry)
        for role, record in registry["roles"].items():
            pair, proof = keys[role], proofs[role]
            if (not isinstance(pair, dict) or set(pair) != {"key", "device_key"}
                    or not isinstance(proof, dict) or set(proof) != {"identity", "device"}
                    or not all(isinstance(k, str) and PUBLIC.fullmatch(k) for k in pair.values())
                    or not verify(bytes.fromhex(pair["key"]), "root-replacement:"+role+":identity", cmd, proof["identity"])
                    or not verify(bytes.fromhex(pair["device_key"]), "root-replacement:"+role+":device", cmd, proof["device"])):
                raise ValueError("invalid replacement proof")
            registry["retired"].extend([record["key"], record["device_key"]])
            record.update(pair)
            record["revoked"] = False
        registry["epoch"] += 1
        validate_registry(registry)
        validate_root(self.root, registry)
        return registry

    def constitutional(self, raw, signatures, *, request_id, before_commit):
        body = canonical({"kind": "constitutional", "raw": raw, "signatures": signatures})
        if not isinstance(request_id, str) or not ID.fullmatch(request_id) or len(body.encode()) > LIMIT:
            raise ValueError("invalid constitutional request")
        def evaluate(version, envelope):
            try:
                cmd = strict_load(raw)
                if (set(cmd) != {"op", "body", "root_hash", "registry_hash", "decision_id", "version",
                                 "state_hash", "policy", "request_id", "issued_at"}
                        or not self.root_bound(cmd, envelope, version, request_id)):
                    return None, "CONSTITUTIONAL_BINDING_DENIED"
                now = int(self.clock())
                data, op = cmd["body"], cmd["op"]
                if op == "emergency_freeze":
                    if data != {} or not self.emergency_signature(cmd, signatures):
                        return None, "EMERGENCY_DENIED"
                    return self._bounded(freeze(envelope, now), "EMERGENCY_FROZEN")
                if not all(r["revoked"] for r in self.registry["roles"].values()):
                    return None, "FREEZE_REQUIRED"
                if op not in {"propose_recovery", "confirm_recovery"} or not isinstance(signatures, dict) or set(signatures) != {"root", "replacement"}:
                    return None, "ROOT_OPERATION_DENIED"
                if not root_signatures(self.root, op, cmd, signatures["root"]):
                    return None, "ROOT_THRESHOLD_DENIED"
                if not isinstance(data, dict) or set(data) != {"id", "keys"} or not isinstance(data["id"], str) or not ID.fullmatch(data["id"]):
                    return None, "ROOT_OPERATION_DENIED"
                replacement = self.replacement(data["keys"], signatures["replacement"], cmd)
                out = copy.deepcopy(envelope)
                existing = out.get("root_recovery")
                if op == "propose_recovery":
                    if existing and ((existing["state"] == "pending" and now < existing["expires_at"]) or existing["id"] == data["id"]):
                        return None, "ROOT_PROPOSAL_EXISTS"
                    out["root_recovery"] = {"id": data["id"], "state": "pending", "keys": copy.deepcopy(data["keys"]), "keys_hash": digest(data["keys"]),
                                            "registry_hash": digest(self.registry), "not_before": now+ROOT_DELAY,
                                            "expires_at": now+ROOT_TTL, "last_time": now}
                    out["constitutional_time"] = now
                    return self._bounded(out, "ROOT_RECOVERY_PENDING")
                if (not existing or existing["state"] != "pending" or existing["id"] != data["id"]
                        or existing["keys_hash"] != digest(data["keys"])
                        or existing["registry_hash"] != digest(self.registry)
                        or now < existing["not_before"] or cmd["issued_at"] < existing["not_before"]
                        or now >= existing["expires_at"]):
                    return None, "ROOT_CONFIRMATION_DENIED"
                out["credential_registry"] = replacement
                out["root_recovery"]["state"] = "completed"
                out["root_recovery"]["last_time"] = now
                out["constitutional_time"] = now
                return self._bounded(out, "ROOT_RECOVERED_NO_EXECUTION")
            except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
                return None, "CONSTITUTIONAL_OPERATION_DENIED"
        return self.store._apply(evaluate, body, request_id, before_commit, "constitutional")
