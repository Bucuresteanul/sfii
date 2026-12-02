import copy
import os
import shutil
import unittest

from authority_store import AuthorityStore, IntegrityError, canonical, digest
from constitutional import ConstitutionalAuthority, ROOT_DELAY, ROOT_TTL
from recovery import read_prepared, tip
from test_cryptographic_authority import CryptoFixture, generate, sign, ACTION


class ConstitutionalTests(CryptoFixture, unittest.TestCase):
    def configure_envelope(self, envelope):
        self.root_paths = {}
        members = {}
        for i in range(4):
            name = "root-" + str(i)
            path = self.base / (name + ".pem")
            self.root_paths[name] = path
            members[name] = generate(path)
        self.root = {"members": members, "threshold": 3, "delay": ROOT_DELAY, "ttl": ROOT_TTL}
        envelope["constitutional_root"] = self.root

    def adapter(self):
        return ConstitutionalAuthority(self.store, clock=lambda: self.now)

    def state(self):
        return self.store.snapshot()["envelope"]

    def root_cmd(self, rid, op, body):
        return self.bound(rid, op=op, body=body, root_hash=digest(self.root))

    def quorum(self, domain, cmd, count=3):
        return {name: sign(path, domain, cmd)
                for name, path in list(self.root_paths.items())[:count]}

    def emergency(self, role=None):
        rid = self.rid()
        cmd = self.root_cmd(rid, "emergency_freeze", {})
        if role:
            paths = self.keys[role]
            signatures = {"role": role, "identity": sign(paths[0], "emergency-freeze:identity", cmd),
                          "device": sign(paths[1], "emergency-freeze:device", cmd)}
        else:
            signatures = self.quorum("emergency-freeze", cmd, 1)
        result = self.rec.constitutional(self.auth, rid, canonical(cmd), signatures)
        self.auth = self.adapter()
        return result

    def new_keys(self, suffix="new"):
        paths, keys = {}, {}
        for role in ("primary", "secondary"):
            pair = [self.base / (suffix+"-"+role+"-id.pem"),
                    self.base / (suffix+"-"+role+"-dev.pem")]
            paths[role] = pair
            keys[role] = {"key": generate(pair[0]), "device_key": generate(pair[1])}
        return paths, {"id": "b"*32, "keys": keys}

    def recovery_command(self, op, data, paths, count=3, issue_time=None):
        rid = self.rid()
        cmd = self.root_cmd(rid, op, data)
        if issue_time is not None:
            cmd["issued_at"] = issue_time
        sig = {"root": self.quorum(op, cmd, count),
               "replacement": {role: {
                   "identity": sign(pair[0], "root-replacement:"+role+":identity", cmd),
                   "device": sign(pair[1], "root-replacement:"+role+":device", cmd)}
                   for role, pair in paths.items()}}
        return rid, canonical(cmd), sig

    def root_recover(self, op, data, paths, count=3, issue_time=None):
        rid, raw, sig = self.recovery_command(op, data, paths, count, issue_time)
        result = self.rec.constitutional(self.auth, rid, raw, sig)
        self.auth = self.adapter()
        return result

    def test_single_root_freeze_is_restrictive(self):
        self.ready()
        prior = copy.deepcopy(self.state())
        self.assertEqual(self.emergency()["reason"], "EMERGENCY_FROZEN")
        state = self.state()
        self.assertTrue(all(v["revoked"] for v in state["credential_registry"]["roles"].values()))
        self.assertEqual(state["authorization_lifecycle"]["state"], "invalidated")
        self.assertEqual(state["constitutional_root"], prior["constitutional_root"])
        self.assertEqual(state["authority"], prior["authority"])
        self.assertEqual(state["execution_policy"], prior["execution_policy"])
        self.assertFalse(self.call("assess")["accepted"])

    def test_single_operational_role_can_freeze_with_device(self):
        self.ready()
        self.assertTrue(self.emergency("secondary")["accepted"])
        self.assertTrue(all(v["revoked"] for v in self.state()["credential_registry"]["roles"].values()))

    def test_emergency_cannot_modify_policy(self):
        rid = self.rid()
        cmd = self.root_cmd(rid, "emergency_freeze", {"threshold": 1})
        self.assertFalse(self.rec.constitutional(self.auth, rid, canonical(cmd),
                         self.quorum("emergency-freeze", cmd, 1))["accepted"])

    def test_root_cannot_self_amend_even_unanimously(self):
        self.emergency()
        rid = self.rid()
        cmd = self.root_cmd(rid, "amend_root", {"threshold": 1})
        self.assertFalse(self.rec.constitutional(self.auth, rid, canonical(cmd),
                         self.quorum("amend_root", cmd, 4))["accepted"])
        self.assertEqual(self.state()["constitutional_root"], self.root)

    def test_root_cannot_recover_without_freeze(self):
        paths, data = self.new_keys()
        self.assertEqual(self.root_recover("propose_recovery", data, paths)["reason"], "FREEZE_REQUIRED")

    def test_two_root_members_cannot_recover(self):
        self.emergency()
        paths, data = self.new_keys()
        self.assertEqual(self.root_recover("propose_recovery", data, paths, count=2)["reason"],
                         "ROOT_THRESHOLD_DENIED")
        self.assertNotIn("root_recovery", self.state())

    def test_full_recovery_with_lost_operational_and_one_root_key(self):
        self.ready()
        self.emergency()
        old_registry = copy.deepcopy(self.state()["credential_registry"])
        for pair in self.keys.values():
            for path in pair:
                path.unlink()
        self.root_paths["root-3"].unlink()
        paths, data = self.new_keys()
        self.assertEqual(self.root_recover("propose_recovery", data, paths)["reason"], "ROOT_RECOVERY_PENDING")
        self.assertTrue(all(v["revoked"] for v in self.state()["credential_registry"]["roles"].values()))
        self.now += ROOT_DELAY
        self.assertEqual(self.root_recover("confirm_recovery", data, paths)["reason"], "ROOT_RECOVERED_NO_EXECUTION")
        state = self.state()
        self.assertEqual(state["constitutional_root"], self.root)
        self.assertEqual(state["root_recovery"]["state"], "completed")
        self.assertTrue(all(not v["revoked"] for v in state["credential_registry"]["roles"].values()))
        for role, record in old_registry["roles"].items():
            self.assertIn(record["key"], state["credential_registry"]["retired"])
            self.assertEqual(record["id"], state["credential_registry"]["roles"][role]["id"])
            self.assertEqual(record["role"], state["credential_registry"]["roles"][role]["role"])
        self.assertEqual(state["authorization_lifecycle"]["state"], "invalidated")
        self.assertFalse(state["execution_policy"]["enabled"])
        self.keys = paths
        self.assertTrue(self.call("start", data={"cycle_id": "c"*32, "action": ACTION,
                                               "expires_at": self.now+300})["accepted"])

    def test_cooling_and_presigned_recovery_confirmation(self):
        self.emergency()
        paths, data = self.new_keys()
        self.root_recover("propose_recovery", data, paths)
        self.now += ROOT_DELAY-1
        self.assertEqual(self.root_recover("confirm_recovery", data, paths)["reason"],
                         "ROOT_CONFIRMATION_DENIED")
        self.now += 1
        self.assertEqual(self.root_recover("confirm_recovery", data, paths,
                                         issue_time=self.now-1)["reason"], "ROOT_CONFIRMATION_DENIED")
        self.assertTrue(self.root_recover("confirm_recovery", data, paths)["accepted"])

    def test_expired_recovery_cannot_confirm(self):
        self.emergency()
        paths, data = self.new_keys()
        self.root_recover("propose_recovery", data, paths)
        self.now += ROOT_TTL
        self.assertFalse(self.root_recover("confirm_recovery", data, paths)["accepted"])
        self.assertTrue(all(v["revoked"] for v in self.state()["credential_registry"]["roles"].values()))

    def test_recovery_keys_bound_and_veto_retires_pending_keys(self):
        self.emergency()
        paths, data = self.new_keys()
        self.root_recover("propose_recovery", data, paths)
        other_paths, other_data = self.new_keys("other")
        self.now += ROOT_DELAY
        self.assertFalse(self.root_recover("confirm_recovery", other_data, other_paths)["accepted"])
        self.assertTrue(self.emergency()["accepted"])
        state = self.state()
        self.assertEqual(state["root_recovery"]["state"], "cancelled")
        for pair in data["keys"].values():
            self.assertTrue(all(k in state["credential_registry"]["retired"] for k in pair.values()))
        data["id"] = "d"*32
        self.assertFalse(self.root_recover("propose_recovery", data, paths)["accepted"])

    def test_root_keys_cannot_become_operational_keys(self):
        paths = [self.root_paths["root-0"], self.root_paths["root-1"]]
        keys = {"key": self.root["members"]["root-0"], "device_key": self.root["members"]["root-1"]}
        rid = self.rid()
        cmd = self.bound(rid, op="rotate", role="primary", keys=keys)
        signatures = self.dual("credential-change", cmd)
        signatures["replacement"] = {"identity": sign(paths[0], "credential-rotation:identity", cmd),
                                     "device": sign(paths[1], "credential-rotation:device", cmd)}
        self.assertFalse(self.rec.govern(self.auth, rid, canonical(cmd), signatures)["accepted"])

    def test_agent_cannot_mutate_root_or_threshold(self):
        s = self.store.snapshot()
        s["envelope"]["constitutional_root"]["threshold"] = 1
        self.assertFalse(self.rec.submit(self.rid(), canonical({"version": s["version"],
                          "proposal": s["envelope"]}))["accepted"])
        self.assertEqual(self.state()["constitutional_root"], self.root)

    def test_genesis_rejects_repeated_and_operational_root_keys(self):
        for key in (self.root["members"]["root-1"], self.registry["roles"]["primary"]["key"]):
            e = copy.deepcopy(self.state())
            e["constitutional_root"]["members"]["root-0"] = key
            other = AuthorityStore(self.base / "other", authority_key=b"a"*32,
                                   journal_key=b"j"*32, policy_version="public-test")
            with self.assertRaises(ValueError):
                other.initialize(e)

    def test_lost_credentials_root_quarantines_pending_incident(self):
        original, _ = self.incident()
        for pair in self.keys.values():
            for path in pair:
                path.unlink()
        rid = self.rid()
        cmd = self.bound(rid, op="QUARANTINE_UNCERTAIN", root_hash=digest(self.root),
                         original=read_prepared(self.witness, original=True))
        with self.assertRaises(IntegrityError):
            self.rec.resolve_indeterminate(self.auth, rid, canonical(cmd),
                                           self.quorum("root-incident-resolution", cmd, 2))
        result = self.rec.resolve_indeterminate(self.auth, rid, canonical(cmd),
                                                self.quorum("root-incident-resolution", cmd))
        self.assertEqual(result["status"], "QUARANTINED")
        self.assertEqual(self.state()["abandoned_requests"][0]["id"], original)
        self.assertTrue(all(v["revoked"] for v in self.state()["credential_registry"]["roles"].values()))
        self.auth = self.adapter()
        paths, data = self.new_keys()
        self.assertTrue(self.root_recover("propose_recovery", data, paths)["accepted"])
        self.now += ROOT_DELAY
        self.assertTrue(self.root_recover("confirm_recovery", data, paths)["accepted"])
        self.assertFalse(self.state()["execution_policy"]["enabled"])

    def test_witness_blocks_registry_rollback_after_emergency(self):
        backup = self.base / "old"
        self.rec.backup(backup)
        self.emergency()
        shutil.copyfile(backup / "authority.sqlite", self.store._path)
        with self.assertRaises(IntegrityError):
            self.reopen().reconcile()

    def test_expired_clock_floor_survives_recovery(self):
        self.emergency()
        paths, data = self.new_keys()
        self.root_recover("propose_recovery", data, paths)
        self.now += ROOT_DELAY
        self.root_recover("confirm_recovery", data, paths)
        self.keys = paths
        self.now -= 1
        self.assertFalse(self.govern("review")["accepted"])


    def test_old_operational_key_cannot_sign_after_root_recovery(self):
        self.ready()
        self.emergency()
        paths, data = self.new_keys()
        self.root_recover("propose_recovery", data, paths)
        self.now += ROOT_DELAY
        self.root_recover("confirm_recovery", data, paths)
        rid = self.rid()
        signed = self.signed(rid, "start", data={
            "cycle_id": "c"*32, "action": ACTION, "expires_at": self.now+300})
        self.assertEqual(self.rec.authorize(self.auth, rid, *signed)["reason"], "BAD_IDENTITY")
        self.keys = paths
        self.assertTrue(self.call("start", data={
            "cycle_id": "c"*32, "action": ACTION, "expires_at": self.now+300})["accepted"])

    def test_root_recovery_commit_rollback_detected_by_retained_witness(self):
        self.emergency()
        paths, data = self.new_keys()
        self.root_recover("propose_recovery", data, paths)
        backup = self.base / "pending"
        self.rec.backup(backup)
        self.now += ROOT_DELAY
        self.assertTrue(self.root_recover("confirm_recovery", data, paths)["accepted"])
        shutil.copyfile(backup / "authority.sqlite", self.store._path)
        with self.assertRaises(IntegrityError):
            self.reopen().reconcile()

    def test_uncertain_root_confirmation_quarantine_retires_prospective_keys(self):
        self.emergency()
        paths, data = self.new_keys()
        self.root_recover("propose_recovery", data, paths)
        self.now += ROOT_DELAY
        original, raw, signatures = self.recovery_command("confirm_recovery", data, paths)
        def worker():
            method = self.auth.constitutional
            def interrupted(*args, **kwargs):
                cb = kwargs["before_commit"]
                def after_prepare(result):
                    cb(result)
                    os._exit(73)
                kwargs["before_commit"] = after_prepare
                return method(*args, **kwargs)
            self.auth.constitutional = interrupted
            self.reopen().constitutional(self.auth, original, raw, signatures)
        proc = self.ctx.Process(target=worker)
        proc.start()
        proc.join(8)
        if proc.is_alive():
            proc.kill()
            proc.join()
            self.fail("worker hung")
        self.assertEqual(proc.exitcode, 73)
        self.assertEqual(self.reopen().reconcile()["status"], "INDETERMINATE_PREPARED")
        rid = self.rid()
        cmd = self.bound(rid, op="QUARANTINE_UNCERTAIN", root_hash=digest(self.root),
                         original=read_prepared(self.witness, original=True))
        result = self.rec.resolve_indeterminate(self.auth, rid, canonical(cmd),
                                                self.quorum("root-incident-resolution", cmd))
        self.assertEqual(result["status"], "QUARANTINED")
        state = self.state()
        self.assertEqual(state["root_recovery"]["state"], "cancelled")
        self.assertTrue(all(v["revoked"] for v in state["credential_registry"]["roles"].values()))
        self.assertEqual(state["abandoned_requests"][-1]["id"], original)
        for pair in data["keys"].values():
            self.assertTrue(all(k in state["credential_registry"]["retired"] for k in pair.values()))
        self.auth = self.adapter()
        with self.assertRaises(IntegrityError):
            self.rec.constitutional(self.auth, original, raw, signatures)
        data["id"] = "e"*32
        self.assertFalse(self.root_recover("propose_recovery", data, paths)["accepted"])


if __name__ == "__main__":
    unittest.main()
