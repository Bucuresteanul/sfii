import copy
import json
import multiprocessing
import os
import socket
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from authority_store import AuthorityStore, IntegrityError, canonical, digest
from recovery import Recovery, tip
from synthesis import synthesize
from trust_boundary import BoundarySession, provision_witness, witness_loop

ROOT = Path(__file__).resolve().parent
RID = "1" * 32


def run_witness(parent, child, path):
    parent.close()
    witness_loop(child, path)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.db = base / "primary.sqlite"
        self.intent = base / "recovery" / "intent.json"
        self.intent.parent.mkdir()
        self.anchor = base / "witness" / "anchor.json"
        self.anchor.parent.mkdir()
        self.backups = base / "backups"
        self.backups.mkdir()
        self.store = AuthorityStore(self.db, authority_key=b"a"*32,
                                    journal_key=b"j"*32, policy_version="test-recovery")
        self.baseline = json.loads((ROOT.parent / "specs" / "example-d3-synthetic.json").read_text())
        self.store.initialize(self.baseline)
        provision_witness(self.anchor)
        self.ctx = multiprocessing.get_context("fork")
        self.witness, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.proc = self.ctx.Process(target=run_witness, args=(self.witness, child, self.anchor))
        self.proc.start()
        child.close()
        self.addCleanup(self.stop)
        self.rec = self.reopen()
        self.rec.provision()

    def stop(self):
        self.witness.close()
        self.proc.join(3)
        if self.proc.is_alive():
            self.proc.kill()
            self.proc.join()

    def reopen(self):
        return Recovery(self.store, self.witness, self.intent, b"r"*32)

    def request(self):
        s = self.store.snapshot()
        proposal = copy.deepcopy(s["envelope"])
        proposal["evidence"].append({"ref": "synthetic-new", "classification": "UNKNOWN"})
        return canonical({"version": s["version"], "proposal": proposal})

    def crash(self, mode, raw):
        def worker():
            rec = self.reopen()
            submit = self.store.submit
            write = rec._write
            def interrupted(*args, **kwargs):
                if mode == "before":
                    os._exit(73)
                result = submit(*args, **kwargs)
                os._exit(73)
            def interrupted_write(record):
                if record["status"] == "clean":
                    os._exit(73)
                write(record)
            if mode == "after_witness":
                rec._write = interrupted_write
            elif mode == "inside_transaction":
                append = self.store._append
                def interrupted_append(*args, **kwargs):
                    append(*args, **kwargs)
                    os._exit(73)
                self.store._append = interrupted_append
            else:
                self.store.submit = interrupted
            rec.submit(RID, raw)
        p = self.ctx.Process(target=worker)
        p.start()
        p.join(5)
        if p.is_alive():
            p.kill()
            p.join()
            self.fail("crash worker hung")
        self.assertEqual(p.exitcode, 73)

    def test_precommit_process_crash_reconciles_without_replay(self):
        raw = self.request()
        self.crash("before", raw)
        rec = self.reopen()
        with self.assertRaises(IntegrityError):
            rec.submit(RID, raw)
        self.assertEqual(rec.reconcile()["status"], "NOT_COMMITTED")
        self.assertEqual(self.store.snapshot()["version"], 0)
        self.assertTrue(rec.submit(RID, raw)["accepted"])

    def test_postcommit_process_crash_returns_original_receipt(self):
        raw = self.request()
        self.crash("after", raw)
        rec = self.reopen()
        result = rec.reconcile()
        self.assertEqual(result["status"], "COMMITTED")
        original = rec.submit(RID, raw)
        self.assertEqual(original["journal_head"], result["receipt"]["journal_head"])
        self.assertEqual(self.store.snapshot()["version"], 1)
        self.assertEqual(tip(self.store)["seq"], 2)

    def test_postwitness_process_crash_reconciles(self):
        raw = self.request()
        self.crash("after_witness", raw)
        self.assertEqual(self.reopen().reconcile()["status"], "COMMITTED")
        self.assertEqual(self.store.snapshot()["version"], 1)

    def test_request_id_collision_never_changes_state(self):
        raw = self.request()
        self.rec.submit(RID, raw)
        before = tip(self.store)
        with self.assertRaises(IntegrityError):
            self.rec.submit(RID, "{}")
        self.assertEqual(tip(self.store), before)

    def test_rejected_receipt_is_idempotent(self):
        result = self.rec.submit(RID, "{}")
        self.assertFalse(result["accepted"])
        self.assertEqual(self.rec.submit(RID, "{}"), result)
        self.assertEqual(tip(self.store)["seq"], 2)

    def test_restore_exact_authenticated_backup_and_receipt(self):
        raw = self.request()
        receipt = self.rec.submit(RID, raw)
        dest = self.backups / "latest"
        anchor = self.rec.backup(dest)
        self.db.unlink()
        self.assertEqual(self.rec.restore(dest), anchor)
        self.assertEqual(self.rec.submit(RID, raw), receipt)
        self.assertEqual(self.store.snapshot()["version"], 1)

    def test_old_authenticated_backup_rejected(self):
        dest = self.backups / "old"
        self.rec.backup(dest)
        self.rec.submit(RID, self.request())
        self.db.unlink()
        with self.assertRaises(IntegrityError):
            self.rec.restore(dest)
        self.assertFalse(self.db.exists())

    def test_tampered_backup_rejected(self):
        dest = self.backups / "latest"
        self.rec.backup(dest)
        with (dest / "authority.sqlite").open("ab") as h:
            h.write(b"alteration")
        self.db.unlink()
        with self.assertRaises(IntegrityError):
            self.rec.restore(dest)
        self.assertFalse(self.db.exists())

    def test_pending_intent_blocks_backup_restore(self):
        dest = self.backups / "old"
        self.rec.backup(dest)
        self.crash("before", self.request())
        self.db.unlink()
        with self.assertRaises(IntegrityError):
            self.rec.restore(dest)

    def test_no_overwrite_of_existing_primary(self):
        dest = self.backups / "latest"
        self.rec.backup(dest)
        with self.assertRaises(IntegrityError):
            self.rec.restore(dest)

    def test_tampered_intent_fails_closed(self):
        obj = json.loads(self.intent.read_text())
        obj["record"]["tip"]["seq"] += 1
        self.intent.write_text(canonical(obj))
        with self.assertRaises(IntegrityError):
            self.rec.reconcile()

    def test_missing_intent_fails_closed(self):
        self.intent.unlink()
        with self.assertRaises(FileNotFoundError):
            self.rec.submit(RID, self.request())

    def test_recovery_ipc_path(self):
        server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with client:
            client.send(canonical({"request_id": RID, "request": json.loads(self.request())}).encode())
            result = BoundarySession(self.store, self.witness, recovery=self.rec).handle(server)
            self.assertEqual(json.loads(client.recv(65536)), result)
            self.assertTrue(result["accepted"])

    def test_synthesis_nine_to_one_preserves_critical_dissent(self):
        roster = [f"synthetic-agent-{i}" for i in range(10)]
        reports = {a: {"position": "support", "evidence": [], "dissent": []} for a in roster}
        reports[roster[-1]] = {"position": "oppose", "evidence": [],
                              "dissent": [{"severity": "critical", "summary": "unique downside"}]}
        s = self.store.snapshot()
        result = synthesize(s, roster, reports)
        package = result["human_review_package"]
        self.assertEqual(package["votes"]["support"], 9)
        self.assertEqual(package["votes"]["oppose"], 1)
        self.assertTrue(package["requires_escalation"])
        self.assertEqual(package["authorization"], "NONE")
        self.assertEqual(package["dissent"][-1]["source"], roster[-1])
        self.assertEqual(package["dissent"][:-1], self.baseline["dissent"])
        self.assertTrue(self.rec.submit(RID, canonical({"version": s["version"],
                    "proposal": result["proposal"]}))["accepted"])
        stored = self.store.snapshot()["envelope"]
        self.assertEqual(stored["dissent"], package["dissent"])
        self.assertEqual(result["package_hash"], digest(package))
        self.assertIn({"ref": "synthetic-review-sha256:" + digest(package), "classification": "INFERENCE"},
                      stored["evidence"])

    def test_synthesis_missing_report_blocks(self):
        with self.assertRaises(ValueError):
            synthesize(self.store.snapshot(), ["a", "b"], {"a": {"position": "support",
                       "evidence": [], "dissent": []}})

    def test_synthesis_agent_cannot_resolve_or_spoof_dissent(self):
        for d in ({"severity": "critical", "summary": "risk", "resolved": True},
                  {"severity": "critical", "summary": "risk", "source": "other"}):
            with self.assertRaises(ValueError):
                synthesize(self.store.snapshot(), ["a"], {"a": {"position": "oppose",
                           "evidence": [], "dissent": [d]}})

    def test_crash_inside_sqlite_transaction_rolls_back_state_and_receipt(self):
        raw = self.request()
        self.crash("inside_transaction", raw)
        self.assertIsNone(self.store.receipt(RID))
        self.assertEqual(self.store.snapshot()["version"], 0)
        self.assertEqual(self.reopen().reconcile(),
                         {"status": "NOT_COMMITTED", "basis": "retained_history_only"})

    def test_rollback_after_witness_ack_is_not_misclassified_as_precommit(self):
        dest = self.backups / "old"
        self.rec.backup(dest)
        self.crash("after_witness", self.request())
        shutil.copyfile(dest / "authority.sqlite", self.db)
        with self.assertRaises(IntegrityError):
            self.reopen().reconcile()
        with self.assertRaises(IntegrityError):
            self.reopen().submit(RID, self.request())

    def test_malformed_backup_manifest_refused(self):
        dest = self.backups / "latest"
        self.rec.backup(dest)
        (dest / "manifest.json").write_text("{}")
        self.db.unlink()
        with self.assertRaises(IntegrityError):
            self.rec.restore(dest)
        self.assertFalse(self.db.exists())


if __name__ == "__main__":
    unittest.main()
