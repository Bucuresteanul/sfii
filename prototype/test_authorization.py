import copy
import json
import multiprocessing
import os
import socket
import shutil
import tempfile
import unittest
from pathlib import Path

from authority_store import AuthorityStore, IntegrityError, canonical, digest, mac
from authorization import Authorization, payload
from recovery import Recovery, tip
from trust_boundary import provision_witness, witness_loop

ROOT = Path(__file__).resolve().parent
ACTION = {"target": "synthetic-target", "parameters": {"units": 12, "currency": "TEST"}}
CYCLE = "a"*32


def run_witness(parent, child, path):
    parent.close()
    witness_loop(child, path)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.db = base / "authority.sqlite"
        self.intent = base / "intent.json"
        self.anchor = base / "checkpoint.json"
        self.store = AuthorityStore(self.db, authority_key=b"a"*32,
                                    journal_key=b"j"*32, policy_version="synthetic-auth")
        envelope = json.loads((ROOT.parent / "specs" / "example-d3-synthetic.json").read_text())
        envelope["dissent"] = []
        self.store.initialize(envelope)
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
        self.identities = {
            "primary": {"id": "synthetic-human-1", "role": "designated-human-authority",
                        "key": b"p"*32, "device_key": b"d"*32},
            "secondary": {"id": "synthetic-human-2", "role": "second-human-confirmer",
                          "key": b"s"*32, "device_key": b"e"*32}}
        self.auth = Authorization(self.store, self.identities, cooling_seconds=60,
                                  max_ttl=600, clock=lambda: self.now)
        self.counter = 0
        self.review()

    def stop(self):
        self.witness.close()
        self.proc.join(3)
        if self.proc.is_alive():
            self.proc.kill()
            self.proc.join()

    def reopen(self):
        return Recovery(self.store, self.witness, self.intent, b"r"*32)

    def rid(self):
        self.counter += 1
        return f"{self.counter:032x}"

    def review(self):
        s = self.store.snapshot()
        cmd = {"decision_id": s["envelope"]["decision_id"], "version": s["version"],
               "state_hash": digest(s["envelope"]), "policy": "synthetic-auth", "to": "review"}
        self.assertTrue(self.rec.transition(self.rid(), canonical(cmd),
                        mac(b"a"*32, "sfii-transition-v1", cmd))["accepted"])

    def signed(self, op, actor="primary", data=None):
        s = self.store.snapshot()
        if data is None:
            data = ({"cycle_id": CYCLE, "action": copy.deepcopy(ACTION), "expires_at": 1300}
                    if op == "start" else {"cycle_id": CYCLE, "action": copy.deepcopy(ACTION)})
        cmd = {"op": op, "actor": actor, "decision_id": s["envelope"]["decision_id"],
               "version": s["version"], "state_hash": digest(s["envelope"]),
               "policy": "synthetic-auth", "body": data,
               "request_id": f"{self.counter:032x}", "issued_at": self.now}
        rec = self.identities[actor]
        return (canonical(cmd), mac(rec["key"], "sfii-auth-v1", cmd),
                mac(rec["device_key"], "sfii-device-v1", cmd))

    def call(self, op, actor="primary", data=None):
        return self.rec.authorize(self.auth, self.rid(), *self.signed(op, actor, data))

    def cycle(self):
        return self.store.snapshot()["envelope"]["authorization_lifecycle"]

    def ready(self):
        self.assertTrue(self.call("start")["accepted"])
        self.now = 1060
        self.assertEqual(self.call("confirm", "secondary")["reason"], "SYNTHETIC_READY_NO_EXECUTION")

    def test_complete_cycle_no_execution(self):
        self.ready()
        self.assertEqual(self.cycle()["state"], "ready")
        self.assertNotEqual(self.cycle()["primary"], self.cycle()["secondary"])
        self.assertEqual(self.call("assess")["reason"], "SYNTHETIC_READY_NO_EXECUTION")
        envelope = self.store.snapshot()["envelope"]
        self.assertFalse(envelope["execution_policy"]["enabled"])
        self.assertEqual(envelope["status"], "review")

    def test_same_identity_and_shared_keys_rejected(self):
        for field in ("id", "key", "device_key", "role"):
            ids = copy.deepcopy(self.identities)
            ids["secondary"][field] = ids["primary"][field]
            with self.assertRaises(ValueError):
                Authorization(self.store, ids, cooling_seconds=60, max_ttl=600)

    def test_wrong_role_cannot_confirm(self):
        self.call("start")
        self.now = 1060
        self.assertEqual(self.call("confirm")["reason"], "SECOND_HUMAN_REQUIRED")

    def test_secondary_cannot_start(self):
        self.assertEqual(self.call("start", "secondary")["reason"], "START_DENIED")

    def test_bad_device_and_bad_identity(self):
        raw, sig, dev = self.signed("start")
        self.assertEqual(self.rec.authorize(self.auth, self.rid(), raw, sig, "0"*64)["reason"], "BAD_DEVICE")
        self.assertEqual(self.rec.authorize(self.auth, self.rid(), raw, "0"*64, dev)["reason"], "BAD_IDENTITY")

    def test_cooling_boundary(self):
        self.call("start")
        self.now = 1059
        self.assertEqual(self.call("confirm", "secondary")["reason"], "COOLING_OFF")
        self.now = 1060
        self.assertEqual(self.call("confirm", "secondary")["reason"], "SYNTHETIC_READY_NO_EXECUTION")

    def test_expiry_boundary_persisted(self):
        self.ready()
        self.now = 1300
        self.assertEqual(self.call("assess")["reason"], "EXPIRED_NO_AUTHORITY")
        self.assertEqual(self.cycle()["state"], "expired")
        self.now = 1200
        self.assertNotEqual(self.call("assess")["reason"], "SYNTHETIC_READY_NO_EXECUTION")

    def test_expiry_before_second_confirmation(self):
        self.call("start")
        self.now = 1300
        self.assertEqual(self.call("confirm", "secondary")["reason"], "EXPIRED_NO_AUTHORITY")

    def test_action_target_and_parameters_bound(self):
        self.call("start")
        self.now = 1060
        for action in ({"target": "other", "parameters": ACTION["parameters"]},
                       {"target": ACTION["target"], "parameters": {"units": 13, "currency": "TEST"}}):
            self.assertEqual(self.call("confirm", "secondary", {"cycle_id": CYCLE, "action": action})["reason"],
                             "ACTION_MISMATCH")
        self.assertEqual(self.cycle()["state"], "cooling_off")

    def test_stale_signed_command_rejected(self):
        self.call("start")
        self.now = 1060
        rid = self.rid()
        signed = self.signed("confirm", "secondary")
        self.assertTrue(self.rec.authorize(self.auth, rid, *signed)["accepted"])
        self.assertEqual(self.rec.authorize(self.auth, self.rid(), *signed)["reason"], "REQUEST_ID_MISMATCH")

    def test_revocation_terminal(self):
        self.ready()
        self.assertEqual(self.call("revoke", "secondary")["reason"], "REVOKED")
        self.assertEqual(self.cycle()["state"], "revoked")
        self.assertEqual(self.call("assess")["reason"], "NO_ACTIVE_CYCLE")

    def append_evidence(self):
        s = self.store.snapshot()
        s["envelope"]["evidence"].append({"ref": "new-material-evidence", "classification": "UNKNOWN"})
        return self.rec.submit(self.rid(), canonical({"version": s["version"], "proposal": s["envelope"]}))

    def test_new_evidence_invalidates_cooling(self):
        self.call("start")
        self.assertTrue(self.append_evidence()["accepted"])
        self.assertEqual(self.cycle()["state"], "invalidated")
        self.now = 1060
        self.assertEqual(self.call("confirm", "secondary")["reason"], "NO_ACTIVE_CYCLE")

    def test_new_evidence_invalidates_ready(self):
        self.ready()
        self.assertTrue(self.append_evidence()["accepted"])
        self.assertEqual(self.cycle()["state"], "invalidated")

    def test_agent_cannot_forge_lifecycle(self):
        self.call("start")
        s = self.store.snapshot()
        s["envelope"]["authorization_lifecycle"]["state"] = "ready"
        self.assertFalse(self.rec.submit(self.rid(), canonical({"version": s["version"],
                                                                "proposal": s["envelope"]}))["accepted"])
        self.assertEqual(self.cycle()["state"], "cooling_off")

    def test_high_dissent_blocks_start(self):
        s = self.store.snapshot()
        s["envelope"]["dissent"].append({"source": "synthetic", "severity": "high", "summary": "risk"})
        self.assertTrue(self.rec.submit(self.rid(), canonical({"version": s["version"],
                                                                "proposal": s["envelope"]}))["accepted"])
        self.assertEqual(self.call("start")["reason"], "UNRESOLVED_DISSENT")

    def test_legacy_transition_cannot_bypass_lifecycle(self):
        self.call("start")
        s = self.store.snapshot()
        cmd = {"decision_id": s["envelope"]["decision_id"], "version": s["version"],
               "state_hash": digest(s["envelope"]), "policy": "synthetic-auth", "to": "awaiting_approval"}
        self.assertEqual(self.rec.transition(self.rid(), canonical(cmd),
                         mac(b"a"*32, "sfii-transition-v1", cmd))["reason"], "LIFECYCLE_MANAGED")

    def test_clock_regression_and_configuration_change(self):
        self.ready()
        self.now = 1050
        self.assertEqual(self.call("assess")["reason"], "CLOCK_OR_CONFIG_CHANGED")
        self.now = 1070
        other = Authorization(self.store, self.identities, cooling_seconds=61,
                              max_ttl=600, clock=lambda: self.now)
        self.assertEqual(self.rec.authorize(other, self.rid(), *self.signed("assess"))["reason"],
                         "CLOCK_OR_CONFIG_CHANGED")

    def test_authority_receipt_idempotent(self):
        rid, signed = self.rid(), self.signed("start")
        result = self.rec.authorize(self.auth, rid, *signed)
        self.assertEqual(self.reopen().authorize(self.auth, rid, *signed), result)
        self.assertEqual(self.cycle()["state"], "cooling_off")

    def crash(self, mode, rid, signed):
        def worker():
            rec = self.reopen()
            original = self.auth.command
            def interrupted(*args, **kwargs):
                if mode == "before":
                    os._exit(73)
                if mode == "prepared":
                    cb = kwargs["before_commit"]
                    def stop_after_prepare(result):
                        cb(result)
                        os._exit(73)
                    kwargs["before_commit"] = stop_after_prepare
                result = original(*args, **kwargs)
                os._exit(73)
            self.auth.command = interrupted
            rec.authorize(self.auth, rid, *signed)
        proc = self.ctx.Process(target=worker)
        proc.start()
        proc.join(5)
        if proc.is_alive():
            proc.kill()
            proc.join()
            self.fail("crash worker hung")
        self.assertEqual(proc.exitcode, 73)

    def test_crash_before_prepare_reconciles(self):
        rid, signed = self.rid(), self.signed("start")
        self.crash("before", rid, signed)
        self.assertEqual(self.reopen().reconcile()["status"], "NOT_COMMITTED")
        self.assertTrue(self.reopen().authorize(self.auth, rid, *signed)["accepted"])

    def test_crash_after_prepare_is_indeterminate_and_blocks(self):
        rid, signed = self.rid(), self.signed("start")
        self.crash("prepared", rid, signed)
        self.assertEqual(self.reopen().reconcile()["status"], "INDETERMINATE_PREPARED")
        self.assertIsNone(self.store.receipt(rid))
        with self.assertRaises(IntegrityError):
            self.reopen().authorize(self.auth, rid, *signed)

    def test_crash_after_commit_recovers_witnessed_receipt(self):
        rid, signed = self.rid(), self.signed("start")
        self.crash("committed", rid, signed)
        result = self.reopen().reconcile()
        self.assertEqual(result["status"], "COMMITTED")
        self.assertEqual(self.reopen().authorize(self.auth, rid, *signed)["journal_head"],
                         result["receipt"]["journal_head"])
        self.assertEqual(self.cycle()["state"], "cooling_off")

    def test_presigned_confirmation_cannot_mature_during_cooling(self):
        self.call("start")
        self.now = 1059
        rid = self.rid()
        signed = self.signed("confirm", "secondary")
        self.now = 1060
        self.assertEqual(self.rec.authorize(self.auth, rid, *signed)["reason"], "COOLING_OFF")
        self.assertEqual(self.cycle()["state"], "cooling_off")

    def test_old_signed_command_rejected_even_without_state_change(self):
        rid = self.rid()
        signed = self.signed("start")
        self.now = 1031
        self.assertEqual(self.rec.authorize(self.auth, rid, *signed)["reason"], "STALE_COMMAND_TIME")

    def test_receipt_domains_prevent_research_replay_of_authority(self):
        rid, signed = self.rid(), self.signed("start")
        self.rec.authorize(self.auth, rid, *signed)
        before = tip(self.store)
        with self.assertRaises(IntegrityError):
            self.rec.submit(rid, payload(*signed))
        self.assertEqual(tip(self.store), before)

    def test_receipt_is_historical_not_current_readiness(self):
        self.call("start")
        self.now = 1060
        rid, signed = self.rid(), self.signed("confirm", "secondary")
        original = self.rec.authorize(self.auth, rid, *signed)
        self.call("revoke")
        self.assertEqual(self.rec.authorize(self.auth, rid, *signed), original)
        self.assertEqual(self.cycle()["state"], "revoked")
        self.assertEqual(self.call("assess")["reason"], "NO_ACTIVE_CYCLE")

    def test_unobserved_commit_rollback_retains_indeterminate_marker(self):
        dest = self.db.parent / "backup"
        self.rec.backup(dest)
        rid, signed = self.rid(), self.signed("start")
        self.crash("committed", rid, signed)
        shutil.copyfile(dest / "authority.sqlite", self.db)
        self.assertEqual(self.reopen().reconcile()["status"], "INDETERMINATE_PREPARED")
        with self.assertRaises(IntegrityError):
            self.reopen().authorize(self.auth, rid, *signed)

    def test_legacy_authority_transition_recovery_after_commit(self):
        # The existing review->research transition also uses the recovery journal.
        s = self.store.snapshot()
        cmd = {"decision_id": s["envelope"]["decision_id"], "version": s["version"],
               "state_hash": digest(s["envelope"]), "policy": "synthetic-auth", "to": "research"}
        raw, sig, rid = canonical(cmd), mac(b"a"*32, "sfii-transition-v1", cmd), self.rid()
        def worker():
            rec = self.reopen()
            original = self.store.transition
            def interrupted(*args, **kwargs):
                original(*args, **kwargs)
                os._exit(73)
            self.store.transition = interrupted
            rec.transition(rid, raw, sig)
        proc = self.ctx.Process(target=worker)
        proc.start()
        proc.join(5)
        if proc.is_alive():
            proc.kill()
            proc.join()
            self.fail("crash worker hung")
        self.assertEqual(proc.exitcode, 73)
        result = self.reopen().reconcile()
        self.assertEqual(result["status"], "COMMITTED")
        self.assertEqual(self.reopen().transition(rid, raw, sig)["journal_head"],
                         result["receipt"]["journal_head"])
        self.assertEqual(self.store.snapshot()["envelope"]["status"], "research")


if __name__ == "__main__":
    unittest.main()
