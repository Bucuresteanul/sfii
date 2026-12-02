import copy
import json
import multiprocessing
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

from authority_store import AuthorityStore, IntegrityError, canonical, digest, mac
from authorization import Authorization
from cryptographic_authority import PublicAuthorization, message, verify
from recovery import Recovery, read_prepared, tip
from trust_boundary import provision_witness, witness_loop

ROOT = Path(__file__).resolve().parent
ACTION = {"target": "synthetic-only", "parameters": {"units": 12}}
CYCLE = "a"*32


def openssl(*args):
    return subprocess.check_output(["/usr/bin/openssl", *args], stderr=subprocess.DEVNULL)


def generate(path):
    openssl("genpkey", "-algorithm", "ED25519", "-out", str(path))
    return openssl("pkey", "-in", str(path), "-pubout", "-outform", "DER")[-32:].hex()


def sign(path, domain, cmd):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "message"
        p.write_bytes(message(domain, cmd))
        return openssl("pkeyutl", "-sign", "-inkey", str(path), "-rawin", "-in", str(p)).hex()


def run_witness(parent, child, path):
    parent.close()
    witness_loop(child, path)


class CryptoFixture:
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.keys = {}
        roles = {}
        for role, name in (("primary", "designated-human-authority"),
                           ("secondary", "second-human-confirmer")):
            directory = self.base / role
            directory.mkdir(mode=0o700)
            paths = [directory / "identity.pem", directory / "device.pem"]
            self.keys[role] = paths
            roles[role] = {"id": "synthetic-" + role, "role": name,
                           "key": generate(paths[0]), "device_key": generate(paths[1]), "revoked": False}
        self.registry = {"epoch": 1, "cooling": 60, "ttl": 600, "roles": roles, "retired": []}
        self.store = AuthorityStore(self.base / "db", authority_key=b"a"*32,
                                    journal_key=b"j"*32, policy_version="public-test")
        envelope = json.loads((ROOT.parent / "specs" / "example-d3-synthetic.json").read_text())
        envelope["dissent"] = []
        envelope["credential_registry"] = self.registry
        self.configure_envelope(envelope)
        self.store.initialize(envelope)
        self.anchor = self.base / "anchor"
        self.intent = self.base / "intent"
        provision_witness(self.anchor)
        self.ctx = multiprocessing.get_context("fork")
        self.witness, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.proc = self.ctx.Process(target=run_witness, args=(self.witness, child, self.anchor))
        self.proc.start()
        child.close()
        self.addCleanup(self.stop)
        self.rec = self.reopen()
        self.rec.provision()
        self.now = 1000
        self.auth = self.adapter()
        self.counter = 0

    def configure_envelope(self, envelope):
        pass

    def stop(self):
        self.witness.close()
        self.proc.join(3)
        if self.proc.is_alive():
            self.proc.kill()
            self.proc.join()

    def reopen(self):
        return Recovery(self.store, self.witness, self.intent, b"r"*32)

    def adapter(self):
        return PublicAuthorization(self.store, clock=lambda: self.now)

    def rid(self):
        self.counter += 1
        return f"{self.counter:032x}"

    def bound(self, rid, **extra):
        s = self.store.snapshot()
        return dict(extra, decision_id=s["envelope"]["decision_id"], version=s["version"],
                    state_hash=digest(s["envelope"]), policy="public-test",
                    registry_hash=digest(s["envelope"]["credential_registry"]),
                    request_id=rid, issued_at=self.now)

    def dual(self, domain, cmd):
        return {role: {"identity": sign(paths[0], domain+":identity", cmd),
                       "device": sign(paths[1], domain+":device", cmd)}
                for role, paths in self.keys.items()}

    def govern(self, op, role="", keys=None):
        rid = self.rid()
        cmd = self.bound(rid, op=op, role=role, keys=keys or {})
        return self.rec.govern(self.auth, rid, canonical(cmd), self.dual("credential-change", cmd))

    def signed(self, rid, op, actor="primary", data=None):
        if data is None:
            data = ({"cycle_id": CYCLE, "action": ACTION, "expires_at": self.now+300}
                    if op == "start" else {"cycle_id": CYCLE, "action": ACTION})
        cmd = self.bound(rid, op=op, actor=actor, body=data)
        paths = self.keys[actor]
        return canonical(cmd), sign(paths[0], "sfii-auth-v1", cmd), sign(paths[1], "sfii-device-v1", cmd)

    def call(self, op, actor="primary", data=None):
        rid = self.rid()
        return self.rec.authorize(self.auth, rid, *self.signed(rid, op, actor, data))

    def start(self):
        self.assertEqual(self.govern("review")["reason"], "PUBLIC_REVIEW")
        self.assertTrue(self.call("start")["accepted"])

    def ready(self):
        self.start()
        self.now += 60
        self.assertEqual(self.call("confirm", "secondary")["reason"], "SYNTHETIC_READY_NO_EXECUTION")

    def rotate(self):
        paths = [self.base / "new-identity.pem", self.base / "new-device.pem"]
        keys = {"key": generate(paths[0]), "device_key": generate(paths[1])}
        rid = self.rid()
        cmd = self.bound(rid, op="rotate", role="primary", keys=keys)
        signatures = self.dual("credential-change", cmd)
        signatures["replacement"] = {
            "identity": sign(paths[0], "credential-rotation:identity", cmd),
            "device": sign(paths[1], "credential-rotation:device", cmd)}
        result = self.rec.govern(self.auth, rid, canonical(cmd), signatures)
        self.assertTrue(result["accepted"])
        old = self.keys["primary"]
        self.keys["primary"] = paths
        self.auth = self.adapter()
        return old, keys

    def crash(self, rid, signed, mode="prepared"):
        def worker():
            original = self.auth.command
            def interrupted(*args, **kwargs):
                cb = kwargs["before_commit"]
                def after_prepare(result):
                    cb(result)
                    if mode == "prepared":
                        os._exit(73)
                kwargs["before_commit"] = after_prepare
                original(*args, **kwargs)
                os._exit(73)
            self.auth.command = interrupted
            self.reopen().authorize(self.auth, rid, *signed)
        p = self.ctx.Process(target=worker)
        p.start()
        p.join(8)
        if p.is_alive():
            p.kill()
            p.join()
            self.fail("worker hung")
        self.assertEqual(p.exitcode, 73)

    def incident(self):
        self.assertTrue(self.govern("review")["accepted"])
        rid = self.rid()
        signed = self.signed(rid, "start")
        self.crash(rid, signed)
        self.assertEqual(self.reopen().reconcile()["status"], "INDETERMINATE_PREPARED")
        return rid, signed

    def resolution(self):
        rid = self.rid()
        cmd = self.bound(rid, op="QUARANTINE_UNCERTAIN",
                         original=read_prepared(self.witness, original=True))
        return rid, canonical(cmd), self.dual("incident-resolution", cmd)


class CryptoTests(CryptoFixture, unittest.TestCase):
    def test_public_only_complete_lifecycle(self):
        self.ready()
        self.assertEqual(self.store.snapshot()["envelope"]["authorization_lifecycle"]["state"], "ready")
        self.assertFalse(self.store.snapshot()["envelope"]["execution_policy"]["enabled"])
        for role in self.auth.identities.values():
            self.assertEqual(len(role["key"]), 32)
            self.assertEqual(len(role["device_key"]), 32)

    def test_signature_domain_and_tampering(self):
        rid = self.rid()
        raw, sig, dev = self.signed(rid, "start")
        cmd = json.loads(raw)
        pub = self.auth.identities["primary"]["key"]
        self.assertTrue(verify(pub, "sfii-auth-v1", cmd, sig))
        self.assertFalse(verify(pub, "sfii-device-v1", cmd, sig))
        cmd["body"]["action"]["parameters"]["units"] = 13
        self.assertFalse(verify(pub, "sfii-auth-v1", cmd, sig))

    def test_no_legacy_transition_or_hmac_downgrade(self):
        s = self.store.snapshot()
        cmd = {"decision_id": s["envelope"]["decision_id"], "version": s["version"],
               "state_hash": digest(s["envelope"]), "policy": "public-test", "to": "review"}
        self.assertEqual(self.rec.transition(self.rid(), canonical(cmd),
                         mac(b"a"*32, "sfii-transition-v1", cmd))["reason"], "PUBLIC_AUTHORITY_REQUIRED")
        self.govern("review")
        old = Authorization(self.store, self.auth.identities, cooling_seconds=60, max_ttl=600,
                            clock=lambda: self.now)
        rid = self.rid()
        self.assertEqual(self.rec.authorize(old, rid, *self.signed(rid, "start"))["reason"],
                         "CREDENTIAL_REGISTRY_MISMATCH")

    def test_rotation_invalidates_and_retired_keys_cannot_return(self):
        self.ready()
        old_registry = copy.deepcopy(self.registry)
        old_paths, keys = self.rotate()
        e = self.store.snapshot()["envelope"]
        self.assertEqual(e["credential_registry"]["epoch"], 2)
        self.assertEqual(e["authorization_lifecycle"]["state"], "invalidated")
        rid = self.rid()
        cmd = self.bound(rid, op="rotate", role="primary", keys={
            "key": old_registry["roles"]["primary"]["key"],
            "device_key": old_registry["roles"]["primary"]["device_key"]})
        signatures = self.dual("credential-change", cmd)
        signatures["replacement"] = {
            "identity": sign(old_paths[0], "credential-rotation:identity", cmd),
            "device": sign(old_paths[1], "credential-rotation:device", cmd)}
        self.assertEqual(self.rec.govern(self.auth, rid, canonical(cmd), signatures)["reason"],
                         "CREDENTIAL_CHANGE_DENIED")
        rid = self.rid()
        cmd = self.bound(rid, op="start", actor="primary", body={
            "cycle_id": "b"*32, "action": ACTION, "expires_at": self.now+300})
        self.assertEqual(self.rec.authorize(self.auth, rid, canonical(cmd),
            sign(old_paths[0], "sfii-auth-v1", cmd), sign(old_paths[1], "sfii-device-v1", cmd))["reason"],
            "BAD_IDENTITY")
        self.assertTrue(self.call("start", data=cmd["body"])["accepted"])

    def test_revocation_freezes_registry(self):
        self.ready()
        self.assertTrue(self.govern("revoke", "secondary")["accepted"])
        self.auth = self.adapter()
        self.assertEqual(self.call("assess")["reason"], "CREDENTIAL_REGISTRY_MISMATCH")
        self.assertEqual(self.govern("rotate", "secondary", {})["reason"], "CREDENTIAL_CHANGE_DENIED")

    def test_missing_second_signature_cannot_rotate(self):
        rid = self.rid()
        cmd = self.bound(rid, op="revoke", role="secondary", keys={})
        sig = self.dual("credential-change", cmd)
        del sig["secondary"]
        self.assertEqual(self.rec.govern(self.auth, rid, canonical(cmd), sig)["reason"],
                         "CREDENTIAL_CHANGE_DENIED")
        self.assertEqual(self.store.snapshot()["envelope"]["credential_registry"]["epoch"], 1)

    def test_public_registry_cannot_be_changed_by_agent(self):
        s = self.store.snapshot()
        s["envelope"]["credential_registry"]["epoch"] += 1
        self.assertFalse(self.rec.submit(self.rid(), canonical({"version": s["version"],
                          "proposal": s["envelope"]}))["accepted"])

    def test_signed_registry_and_time_binding(self):
        self.govern("review")
        rid = self.rid()
        raw, sig, dev = self.signed(rid, "start")
        self.now += 31
        self.assertEqual(self.rec.authorize(self.auth, rid, raw, sig, dev)["reason"], "STALE_COMMAND_TIME")

    def test_dual_quarantine_preserves_unknown_and_blocks_original(self):
        original, signed = self.incident()
        rid, raw, signatures = self.resolution()
        result = self.rec.resolve_indeterminate(self.auth, rid, raw, signatures)
        self.assertEqual(result["status"], "QUARANTINED")
        self.assertEqual(self.reopen().reconcile()["status"], "CLEAN")
        e = self.store.snapshot()["envelope"]
        self.assertEqual(e["abandoned_requests"][0]["id"], original)
        self.assertEqual(e["abandoned_requests"][0]["outcome"], "UNKNOWN_QUARANTINED")
        self.assertTrue((Path(str(self.anchor)+".incident-"+original)).exists())
        before = tip(self.store)
        with self.assertRaises(IntegrityError):
            self.rec.authorize(self.auth, original, *signed)
        self.assertEqual(tip(self.store), before)
        self.assertTrue(self.call("start")["accepted"])

    def test_quarantine_requires_both_roles(self):
        self.incident()
        rid, raw, signatures = self.resolution()
        del signatures["secondary"]
        with self.assertRaises(IntegrityError):
            self.rec.resolve_indeterminate(self.auth, rid, raw, signatures)
        self.assertEqual(self.reopen().reconcile()["status"], "INDETERMINATE_PREPARED")

    def test_resolution_commit_crash_reconciles(self):
        self.incident()
        rid, raw, signatures = self.resolution()
        def worker():
            original = self.store._apply
            def interrupted(*args, **kwargs):
                original(*args, **kwargs)
                os._exit(73)
            self.store._apply = interrupted
            self.reopen().resolve_indeterminate(self.auth, rid, raw, signatures)
        p = self.ctx.Process(target=worker)
        p.start()
        p.join(8)
        if p.is_alive():
            p.kill()
            p.join()
            self.fail("worker hung")
        self.assertEqual(p.exitcode, 73)
        self.assertEqual(self.reopen().reconcile()["status"], "QUARANTINED")
        self.assertEqual(self.reopen().reconcile()["status"], "CLEAN")

    def test_replacement_key_possession_required(self):
        paths = [self.base / "new1.pem", self.base / "new2.pem"]
        keys = {"key": generate(paths[0]), "device_key": generate(paths[1])}
        rid = self.rid()
        cmd = self.bound(rid, op="rotate", role="primary", keys=keys)
        signatures = self.dual("credential-change", cmd)
        signatures["replacement"] = {"identity": "0"*128, "device": "0"*128}
        self.assertEqual(self.rec.govern(self.auth, rid, canonical(cmd), signatures)["reason"],
                         "REPLACEMENT_POSSESSION_REQUIRED")
        self.assertEqual(self.store.snapshot()["envelope"]["credential_registry"]["epoch"], 1)

    def test_quarantine_invalidates_existing_ready_cycle(self):
        self.ready()
        original = self.rid()
        signed = self.signed(original, "assess")
        self.crash(original, signed)
        self.assertEqual(self.rec.reconcile()["status"], "INDETERMINATE_PREPARED")
        rid, raw, signatures = self.resolution()
        self.assertEqual(self.rec.resolve_indeterminate(self.auth, rid, raw, signatures)["status"],
                         "QUARANTINED")
        cycle = self.store.snapshot()["envelope"]["authorization_lifecycle"]
        self.assertEqual(cycle["state"], "invalidated")
        self.assertEqual(cycle["invalidated_by"], "INCIDENT_QUARANTINE")
        self.assertEqual(self.call("assess")["reason"], "NO_ACTIVE_CYCLE")

    def test_uncertain_credential_change_quarantines_all_credentials(self):
        self.start()
        original = self.rid()
        cmd = self.bound(original, op="revoke", role="secondary", keys={})
        signatures = self.dual("credential-change", cmd)
        def worker():
            method = self.auth.change_credentials
            def interrupted(*args, **kwargs):
                cb = kwargs["before_commit"]
                def after_prepare(result):
                    cb(result)
                    os._exit(73)
                kwargs["before_commit"] = after_prepare
                return method(*args, **kwargs)
            self.auth.change_credentials = interrupted
            self.reopen().govern(self.auth, original, canonical(cmd), signatures)
        proc = self.ctx.Process(target=worker)
        proc.start()
        proc.join(8)
        if proc.is_alive():
            proc.kill()
            proc.join()
            self.fail("worker hung")
        self.assertEqual(proc.exitcode, 73)
        self.assertEqual(self.reopen().reconcile()["status"], "INDETERMINATE_PREPARED")
        rid, raw, sig = self.resolution()
        self.assertEqual(self.rec.resolve_indeterminate(self.auth, rid, raw, sig)["status"],
                         "QUARANTINED")
        e = self.store.snapshot()["envelope"]
        self.assertTrue(all(v["revoked"] for v in e["credential_registry"]["roles"].values()))
        self.auth = self.adapter()
        self.assertEqual(self.call("assess")["reason"], "CREDENTIAL_REGISTRY_MISMATCH")

    def test_resolution_precommit_crash_requires_explicit_same_command(self):
        self.incident()
        rid, raw, signatures = self.resolution()
        def worker():
            method = self.store._apply
            def interrupted(evaluate, body, request_id, before_commit, request_kind):
                def after_prepare(result):
                    before_commit(result)
                    os._exit(73)
                return method(evaluate, body, request_id, after_prepare, request_kind)
            self.store._apply = interrupted
            self.reopen().resolve_indeterminate(self.auth, rid, raw, signatures)
        proc = self.ctx.Process(target=worker)
        proc.start()
        proc.join(8)
        if proc.is_alive():
            proc.kill()
            proc.join()
            self.fail("worker hung")
        self.assertEqual(proc.exitcode, 73)
        self.assertEqual(self.reopen().reconcile()["status"], "INDETERMINATE_RESOLUTION")
        with self.assertRaises(IntegrityError):
            self.reopen().resolve_indeterminate(self.auth, self.rid(), raw, signatures)
        self.assertEqual(self.reopen().resolve_indeterminate(self.auth, rid, raw, signatures)["status"],
                         "QUARANTINED")

    def test_mismatched_genesis_roles_refused(self):
        envelope = copy.deepcopy(self.store.snapshot()["envelope"])
        envelope["credential_registry"]["roles"]["secondary"]["role"] = "unrelated-role"
        other = AuthorityStore(self.base / "other", authority_key=b"a"*32,
                               journal_key=b"j"*32, policy_version="public-test")
        with self.assertRaises(ValueError):
            other.initialize(envelope)


if __name__ == "__main__":
    unittest.main()
