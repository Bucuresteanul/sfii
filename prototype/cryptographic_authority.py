"""Synthetic public-key authority. OpenSSL Ed25519; no private key API here."""
import copy
import re
import subprocess
import tempfile
from pathlib import Path

from authorization import Authorization, ACTIVE, ID, payload
from authority_store import IntegrityError, LIMIT, canonical, digest, strict_load

PUBLIC = re.compile(r"[0-9a-f]{64}")
SIGNATURE = re.compile(r"[0-9a-f]{128}")
SPKI = bytes.fromhex("302a300506032b6570032100")


def message(domain, command):
    return ("sfii-ed25519-v1:" + domain + "\x00" + canonical(command)).encode()


def verify(public, domain, command, signature):
    if (not isinstance(public, bytes) or len(public) != 32
            or not isinstance(signature, str) or not SIGNATURE.fullmatch(signature)):
        return False
    try:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "public").write_bytes(SPKI + public)
            (p / "message").write_bytes(message(domain, command))
            (p / "signature").write_bytes(bytes.fromhex(signature))
            return subprocess.run(
                ["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                 "-inkey", str(p / "public"), "-rawin", "-in", str(p / "message"),
                 "-sigfile", str(p / "signature")],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                env={"PATH": "/usr/bin:/bin", "LANG": "C"}).returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def validate_registry(registry):
    if (not isinstance(registry, dict) or set(registry) !=
            {"epoch", "cooling", "ttl", "roles", "retired"}
            or type(registry["epoch"]) is not int or registry["epoch"] < 1
            or type(registry["cooling"]) is not int or type(registry["ttl"]) is not int
            or not 0 < registry["cooling"] < registry["ttl"] <= 86400*30
            or not isinstance(registry["roles"], dict)
            or set(registry["roles"]) != {"primary", "secondary"}
            or not isinstance(registry["retired"], list)
            or not all(isinstance(k, str) and PUBLIC.fullmatch(k) for k in registry["retired"])
            or len(set(registry["retired"])) != len(registry["retired"])):
        raise ValueError("invalid credential registry")
    keys = list(registry["retired"])
    identities, roles = [], []
    for record in registry["roles"].values():
        if (not isinstance(record, dict) or set(record) != {"id", "role", "key", "device_key", "revoked"}
                or type(record["revoked"]) is not bool
                or not all(isinstance(record[k], str) and record[k].strip() for k in ("id", "role"))):
            raise ValueError("invalid identity")
        identities.append(record["id"])
        roles.append(record["role"])
        for k in ("key", "device_key"):
            if not isinstance(record[k], str) or not PUBLIC.fullmatch(record[k]) or record[k] in keys:
                raise ValueError("duplicate or retired public key")
            keys.append(record[k])
    if len(set(identities)) != 2 or len(set(roles)) != 2:
        raise ValueError("duplicate identity or role")
    return copy.deepcopy(registry)


class PublicAuthorization(Authorization):
    """Reuse the lifecycle, but verify exclusively with pinned public keys."""
    def __init__(self, store, *, clock=None):
        registry = validate_registry(store.snapshot()["envelope"]["credential_registry"])
        identities = {role: {"id": rec["id"], "role": rec["role"],
                     "key": bytes.fromhex(rec["key"]), "device_key": bytes.fromhex(rec["device_key"])}
                     for role, rec in registry["roles"].items()}
        super().__init__(store, identities, cooling_seconds=registry["cooling"],
                         max_ttl=registry["ttl"], clock=clock)
        self.registry = registry
        self.config_hash = digest(registry)

    def _command_fields(self):
        return super()._command_fields() | {"registry_hash"}

    def _command_config(self, cmd):
        return cmd["registry_hash"] == self.config_hash

    def _registry_allowed(self, envelope):
        return (envelope.get("credential_registry") == self.registry
                and not any(r["revoked"] for r in self.registry["roles"].values()))

    def _allows_rotated_cycle(self):
        return True

    @staticmethod
    def _verify(key, domain, cmd, signature):
        return verify(key, domain, cmd, signature)

    def bound(self, cmd, envelope, version, request_id):
        now = int(self.clock())
        return (type(cmd["version"]) is int and cmd["version"] == version
                and cmd["decision_id"] == envelope["decision_id"]
                and cmd["state_hash"] == digest(envelope) and cmd["policy"] == self.store._policy
                and cmd["registry_hash"] == digest(self.registry) and cmd["request_id"] == request_id
                and type(cmd["issued_at"]) is int and 0 <= now and now-30 <= cmd["issued_at"] <= now
                and now >= envelope.get("constitutional_time", 0)
                and (not envelope.get("authorization_lifecycle")
                     or now >= envelope["authorization_lifecycle"]["last_time"]))

    def dual(self, domain, cmd, signatures):
        if not isinstance(signatures, dict) or set(signatures) != {"primary", "secondary"}:
            return False
        for role, rec in self.registry["roles"].items():
            pair = signatures[role]
            if (rec["revoked"] or not isinstance(pair, dict) or set(pair) != {"identity", "device"}
                    or not verify(bytes.fromhex(rec["key"]), domain+":identity", cmd, pair["identity"])
                    or not verify(bytes.fromhex(rec["device_key"]), domain+":device", cmd, pair["device"])):
                return False
        return True

    def change_credentials(self, raw, signatures, *, request_id, before_commit):
        body = canonical({"kind": "credential-change", "raw": raw, "signatures": signatures})
        if not isinstance(request_id, str) or not ID.fullmatch(request_id) or len(body.encode()) > LIMIT:
            raise ValueError("invalid credential request")
        def evaluate(version, envelope):
            try:
                cmd = strict_load(raw)
                if (set(cmd) != {"op", "role", "keys", "version", "decision_id", "state_hash",
                                 "policy", "registry_hash", "request_id", "issued_at"}
                        or not self._registry_allowed(envelope)
                        or not self.bound(cmd, envelope, version, request_id)
                        or not isinstance(signatures, dict)
                        or set(signatures) != ({"primary", "secondary", "replacement"}
                            if cmd["op"] == "rotate" else {"primary", "secondary"})
                        or not self.dual("credential-change", cmd,
                                         {k: signatures[k] for k in ("primary", "secondary")})):
                    return None, "CREDENTIAL_CHANGE_DENIED"
                if cmd["op"] == "review":
                    if (cmd["role"] != "" or cmd["keys"] != {} or envelope["status"] != "research"
                            or envelope.get("synthetic") is not True or envelope["decision_class"] != "D3"
                            or envelope["execution_policy"]["enabled"] is not False):
                        return None, "REVIEW_DENIED"
                    return self._bounded(dict(envelope, status="review"), "PUBLIC_REVIEW")
                role = cmd["role"]
                if role not in self.registry["roles"]:
                    return None, "CREDENTIAL_CHANGE_DENIED"
                if envelope.get("synthetic") is not True or envelope["decision_class"] != "D3" or envelope["execution_policy"]["enabled"] is not False:
                    return None, "CREDENTIAL_CHANGE_DENIED"
                updated = copy.deepcopy(self.registry)
                rec = updated["roles"][role]
                if cmd["op"] == "rotate" and isinstance(cmd["keys"], dict) and set(cmd["keys"]) == {"key", "device_key"}:
                    proof = signatures["replacement"]
                    if (not isinstance(proof, dict) or set(proof) != {"identity", "device"}
                            or not all(isinstance(v, str) and PUBLIC.fullmatch(v) for v in cmd["keys"].values())
                            or not verify(bytes.fromhex(cmd["keys"]["key"]), "credential-rotation:identity", cmd, proof["identity"])
                            or not verify(bytes.fromhex(cmd["keys"]["device_key"]), "credential-rotation:device", cmd, proof["device"])):
                        return None, "REPLACEMENT_POSSESSION_REQUIRED"
                    updated["retired"].extend([rec["key"], rec["device_key"]])
                    rec.update(cmd["keys"])
                elif cmd["op"] == "revoke" and cmd["keys"] == {}:
                    rec["revoked"] = True
                else:
                    return None, "CREDENTIAL_CHANGE_DENIED"
                updated["epoch"] += 1
                validate_registry(updated)
                if "constitutional_root" in envelope:
                    from constitutional import validate_root
                    validate_root(envelope["constitutional_root"], updated)
                out = copy.deepcopy(envelope)
                out["credential_registry"] = updated
                cycle = out.get("authorization_lifecycle")
                if cycle is not None:
                    cycle["state"] = "invalidated"
                    cycle["invalidated_by"] = "CREDENTIAL_CHANGE"
                    cycle["last_time"] = int(self.clock())
                return self._bounded(out, "CREDENTIALS_CHANGED_NO_EXECUTION")
            except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
                return None, "CREDENTIAL_CHANGE_DENIED"
        return self.store._apply(evaluate, body, request_id, before_commit, "credential-change")
