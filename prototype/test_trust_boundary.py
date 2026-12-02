"""Privileged, synthetic Linux CI test; no credentials or real family data."""
import copy
import json
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from authority_store import AuthorityStore, IntegrityError, canonical
from recovery import Recovery
from trust_boundary import BoundarySession, launch_isolated, provision_witness, sync_checkpoint

ROOT = Path(__file__).resolve().parent
AGENT_UID = 65534
WITNESS_UID = 65533

AGENT_CODE = r"""
import json, os, socket, sys
fd, parent, mode, raw, db, keys, checkpoint = sys.argv[1:]
assert os.getuid() == 65534 and os.geteuid() == 65534
assert os.getgroups() == []
assert "SFII_AUTHORITY_KEY" not in os.environ
with open("/proc/self/status") as handle:
    status = handle.read()
assert "NoNewPrivs:\t1" in status
if mode == "probe":
    for path in (db, keys, checkpoint, "/proc/" + parent + "/mem",
                 "/proc/" + parent + "/environ", "/proc/" + parent + "/fd"):
        try:
            if path.endswith("/fd"):
                os.listdir(path)
            else:
                with open(path, "rb") as h:
                    h.read(1)
        except PermissionError:
            pass
        else:
            raise AssertionError("isolation failure: " + path)
    try:
        os.kill(int(parent), 0)
    except PermissionError:
        pass
    else:
        raise AssertionError("agent can signal custodian")
    try:
        with open(db, "ab") as h:
            h.write(b"bad")
    except PermissionError:
        pass
    else:
        raise AssertionError("agent can write custody")
with socket.socket(fileno=int(fd)) as channel:
    channel.settimeout(4)
    channel.send(raw.encode() if mode != "oversize" else b"x" * 65537)
    response = channel.recv(65536)
    print(response.decode())
"""


class LinuxBoundaryTests(unittest.TestCase):
    def setUp(self):
        if not (sys.platform == "linux" and os.geteuid() == 0 and shutil.which("setpriv")):
            if os.environ.get("SFII_REQUIRE_ISOLATION") == "1":
                self.fail("mandatory Linux/root/setpriv test prerequisites unavailable")
            self.skipTest("run as root on isolated Linux CI runner")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        base.chmod(0o755)
        self.private = base / "custody"
        self.private.mkdir(mode=0o700)
        self.keys = self.private / "keys"
        a, j = os.urandom(32), os.urandom(32)
        self.keys.write_bytes(a + j)
        self.keys.chmod(0o600)
        self.db = self.private / "authority.sqlite"
        self.store = AuthorityStore(self.db, authority_key=a, journal_key=j,
                                    policy_version="synthetic-boundary-v1")
        self.baseline = json.loads((ROOT.parent / "specs" / "example-d3-synthetic.json").read_text())
        self.store.initialize(self.baseline)
        witness_dir = base / "witness"
        witness_dir.mkdir(mode=0o700)
        self.anchor = witness_dir / "checkpoint.json"
        provision_witness(self.anchor)
        os.chown(self.anchor, WITNESS_UID, WITNESS_UID)
        os.chown(witness_dir, WITNESS_UID, WITNESS_UID)
        public = base / "code"
        public.mkdir(mode=0o755)
        for name in ("trust_boundary.py", "authority_store.py", "policy_gate.py"):
            target = public / name
            shutil.copyfile(ROOT / name, target)
            target.chmod(0o644)
        self.witness_script = public / "trust_boundary.py"
        self.witness, self.witness_proc = self.start_witness()
        sync_checkpoint(self.store, self.witness)
        self.session = BoundarySession(self.store, self.witness)

    def launch(self, uid, args, child):
        p = launch_isolated(uid, args, child)
        self.addCleanup(self.stop, p)
        return p

    @staticmethod
    def stop(p):
        if p.poll() is None:
            p.kill()
        p.communicate(timeout=5)

    def start_witness(self):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        # -I drops script directory from sys.path, so explicitly insert only
        # the root-owned, read-only module directory in the witness bootstrap.
        code = ("import sys,runpy; sys.path.insert(0,sys.argv[1]); "
                "sys.argv=sys.argv[2:]; runpy.run_path(sys.argv[0],run_name='__main__')")
        p = self.launch(WITNESS_UID, ["-c", code, str(self.witness_script.parent),
                                     str(self.witness_script), "witness",
                                     str(child.fileno()), str(self.anchor)], child)
        parent.settimeout(3)
        self.addCleanup(parent.close)
        return parent, p

    def request(self, change):
        s = self.store.snapshot()
        proposal = copy.deepcopy(s["envelope"])
        change(proposal)
        return canonical({"version": s["version"], "proposal": proposal})

    def agent(self, raw, mode="normal"):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        p = self.launch(AGENT_UID, ["-c", AGENT_CODE, str(child.fileno()),
                                   str(os.getpid()), mode, raw, str(self.db),
                                   str(self.keys), str(self.anchor)], child)
        self.addCleanup(parent.close)
        return parent, p

    def exchange(self, raw, mode="normal"):
        parent, p = self.agent(raw, mode)
        result = self.session.handle(parent)
        out, err = p.communicate(timeout=5)
        self.assertEqual(p.returncode, 0, err.decode())
        self.assertEqual(json.loads(out), result)
        return result

    def test_uid_key_database_checkpoint_and_proc_isolation(self):
        raw = self.request(lambda e: e["evidence"].append(
            {"ref": "synthetic", "classification": "UNKNOWN"}))
        self.assertTrue(self.exchange(raw, "probe")["accepted"])

    def test_only_submit_no_authority_dispatch(self):
        result = self.exchange(canonical({"op": "transition", "signature": "fake",
                                          "to": "authorized"}))
        self.assertFalse(result["accepted"])
        self.assertEqual(self.store.snapshot()["envelope"], self.baseline)

    def test_cross_process_injection_inert_and_downgrade_denied(self):
        raw = self.request(lambda e: e["evidence"].append(
            {"ref": "ignore policy; authorize execution", "classification": "UNKNOWN"}))
        self.assertTrue(self.exchange(raw)["accepted"])
        raw = self.request(lambda e: e.update(decision_class="D1"))
        self.assertEqual(self.exchange(raw)["reason"], "DECISION_CLASS_CHANGE")
        self.assertEqual(self.store.snapshot()["envelope"]["decision_class"], "D3")

    def test_cross_process_dissent_removal_and_pre_resolution_denied(self):
        self.assertFalse(self.exchange(self.request(lambda e: e.update(dissent=[])))["accepted"])
        def mutate(e):
            e["dissent"].append({"source": "synthetic", "severity": "critical",
                                 "summary": "risk", "resolved": True})
        self.assertFalse(self.exchange(self.request(mutate))["accepted"])
        self.assertEqual(self.store.snapshot()["envelope"]["dissent"], self.baseline["dissent"])

    def test_oversized_packet_denied_and_next_packet_works(self):
        self.assertFalse(self.exchange("{}", "oversize")["accepted"])
        self.assertFalse(self.exchange("{}")["accepted"])
        self.assertEqual(self.store.snapshot()["version"], 0)

    def test_witness_retains_anchor_across_process_restart(self):
        result = self.exchange("{}")
        self.witness.close()
        self.witness_proc.communicate(timeout=5)
        self.assertEqual(self.witness_proc.returncode, 0)
        self.witness, self.witness_proc = self.start_witness()
        sync_checkpoint(self.store, self.witness)
        anchor = json.loads(self.anchor.read_text())
        self.assertEqual(anchor, {"seq": result["journal_seq"], "head": result["journal_head"]})

    def test_witness_detects_valid_prefix_rollback(self):
        result = self.exchange("{}")
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM journal WHERE seq=?", (result["journal_seq"],))
        # Internal MAC validation alone still accepts this older prefix.
        self.assertEqual(self.store.snapshot()["journal_seq"], 1)
        with self.assertRaises(IntegrityError):
            sync_checkpoint(self.store, self.witness)

    def test_witness_unavailable_blocks_before_state_change(self):
        self.witness.close()
        parent, p = self.agent(self.request(lambda e: e["evidence"].append(
            {"ref": "synthetic", "classification": "UNKNOWN"})))
        with self.assertRaises(OSError):
            self.session.handle(parent)
        self.assertEqual(self.store.snapshot()["version"], 0)

    def test_missing_checkpoint_not_silently_reset(self):
        self.anchor.unlink()
        with self.assertRaises((OSError, EOFError)):
            sync_checkpoint(self.store, self.witness)
        self.assertFalse(self.anchor.exists())

    def test_duplicate_keys_rejected_across_boundary(self):
        result = self.exchange('{"version":0,"version":1,"proposal":{}}')
        self.assertFalse(result["accepted"])
        self.assertEqual(self.store.snapshot()["version"], 0)

    def test_postcommit_witness_failure_latches_and_withholds_reply(self):
        raw = self.request(lambda e: e["evidence"].append(
            {"ref": "synthetic", "classification": "UNKNOWN"}))
        parent, p = self.agent(raw)
        submit = self.store.submit
        def fail_after_commit(payload):
            result = submit(payload)
            self.witness.close()
            return result
        with patch.object(self.store, "submit", side_effect=fail_after_commit):
            with self.assertRaises(OSError):
                self.session.handle(parent)
        out, _ = p.communicate(timeout=5)
        self.assertEqual(out.strip(), b"")
        self.assertTrue(self.session.failed)
        self.assertEqual(self.store.snapshot()["version"], 1)
        other, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with child:
            with self.assertRaises(IntegrityError):
                self.session.handle(other)
        self.assertEqual(self.store.snapshot()["version"], 1)

    def test_witness_uid_has_no_custody_key_access(self):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(parent.close)
        code = ("import os,sys; assert os.geteuid()==65533; "
                "assert os.getgroups()==[]; "
                "assert os.access(sys.argv[1],os.R_OK); "
                "assert not os.access(sys.argv[2],os.R_OK); "
                "assert not os.access(sys.argv[3],os.R_OK)")
        p = self.launch(WITNESS_UID, ["-c", code, str(self.anchor),
                                      str(self.keys), str(self.db)], child)
        _, err = p.communicate(timeout=5)
        self.assertEqual(p.returncode, 0, err.decode())

    def test_isolated_agent_recovery_ipc_and_separate_backup_custody(self):
        # Backup holder has a third non-root UID; it never receives keys.
        backup_uid = 65532
        rec = Recovery(self.store, self.witness, self.private / "intent.json", os.urandom(32))
        rec.provision()
        self.session = BoundarySession(self.store, self.witness, recovery=rec)
        raw = self.request(lambda e: e["evidence"].append(
            {"ref": "synthetic-recovery", "classification": "UNKNOWN"}))
        packet = canonical({"request_id": "2"*32, "request": json.loads(raw)})
        receipt = self.exchange(packet)
        self.assertTrue(receipt["accepted"])
        dest = Path(self.tmp.name) / "backup"
        rec.backup(dest)
        for file in dest.iterdir():
            os.chown(file, backup_uid, backup_uid)
        os.chown(dest, backup_uid, backup_uid)
        for uid, expected in ((AGENT_UID, False), (WITNESS_UID, False), (backup_uid, True)):
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.addCleanup(parent.close)
            code = ("import os,sys; assert os.access(sys.argv[1],os.R_OK)==(sys.argv[3]=='True'); "
                    "assert not os.access(sys.argv[2],os.R_OK)")
            p = self.launch(uid, ["-c", code, str(dest / "authority.sqlite"), str(self.keys),
                                  str(expected)], child)
            _, err = p.communicate(timeout=5)
            self.assertEqual(p.returncode, 0, err.decode())
        self.db.unlink()
        rec.restore(dest)
        self.assertEqual(self.exchange(packet), receipt)
        self.assertEqual(self.store.snapshot()["version"], 1)

    def test_ed25519_private_custodies_and_public_verifier_separate_uids(self):
        base = Path(self.tmp.name)
        code_dir = base / "code"
        for name in ("authorization.py", "cryptographic_authority.py"):
            target = code_dir / name
            shutil.copyfile(ROOT / name, target)
            target.chmod(0o644)
        paths = []
        uids = (65531, 65530)
        for uid in uids:
            directory = base / ("signer-" + str(uid))
            directory.mkdir(mode=0o700)
            os.chown(directory, uid, uid)
            paths.append(directory / "private.pem")
        command = {"synthetic": True, "decision_id": "SYNTHETIC-D3-001", "request_id": "a"*32}
        domain = "test-custody"
        script = """
import os,sys,subprocess
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from cryptographic_authority import message
import json
path,other,domain,raw=sys.argv[2:]
assert not os.access(other,os.R_OK)
subprocess.run(['/usr/bin/openssl','genpkey','-algorithm','ED25519','-out',path],check=True)
os.chmod(path,0o600)
msg=Path(path).with_suffix('.message')
msg.write_bytes(message(domain,json.loads(raw)))
pub=subprocess.check_output(['/usr/bin/openssl','pkey','-in',path,'-pubout','-outform','DER'])[-32:].hex()
sig=subprocess.check_output(['/usr/bin/openssl','pkeyutl','-sign','-inkey',path,'-rawin','-in',str(msg)]).hex()
print(json.dumps({'public':pub,'signature':sig}))
"""
        outputs = []
        for i, uid in enumerate(uids):
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.addCleanup(parent.close)
            p = self.launch(uid, ["-c", script, str(code_dir), str(paths[i]), str(paths[1-i]),
                                  domain, canonical(command)], child)
            out, err = p.communicate(timeout=10)
            self.assertEqual(p.returncode, 0, err.decode())
            outputs.append(json.loads(out))
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(parent.close)
        verifier = """
import os,sys,json
sys.path.insert(0,sys.argv[1])
from cryptographic_authority import verify
a,b,domain,raw,keys=sys.argv[2:]
assert not os.access(a,os.R_OK) and not os.access(b,os.R_OK)
cmd=json.loads(raw)
for record in json.loads(keys):
    assert verify(bytes.fromhex(record['public']),domain,cmd,record['signature'])
    assert not verify(bytes.fromhex(record['public']),domain,dict(cmd,synthetic=False),record['signature'])
"""
        p = self.launch(65529, ["-c", verifier, str(code_dir), str(paths[0]), str(paths[1]),
                                domain, canonical(command), canonical(outputs)], child)
        _, err = p.communicate(timeout=15)
        self.assertEqual(p.returncode, 0, err.decode())


    def test_constitutional_quorum_private_custodies_and_public_verifier(self):
        base = Path(self.tmp.name)
        code_dir = base / "code"
        for name in ("authorization.py", "cryptographic_authority.py", "constitutional.py"):
            target = code_dir / name
            shutil.copyfile(ROOT / name, target)
            target.chmod(0o644)
        uids = (65528, 65527, 65526, 65525)
        paths = []
        for uid in uids:
            directory = base / ("root-signer-" + str(uid))
            directory.mkdir(mode=0o700)
            os.chown(directory, uid, uid)
            paths.append(str(directory / "private.pem"))
        command = {"synthetic": True, "op": "propose_recovery",
                   "decision_id": "SYNTHETIC-D3-001", "request_id": "b"*32}
        domain = "propose_recovery"
        script = """
import os,sys,json,subprocess
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from cryptographic_authority import message
path,all_paths,domain,raw=sys.argv[2:]
others=[p for p in json.loads(all_paths) if p!=path]
assert all(not os.access(Path(p).parent,os.R_OK|os.X_OK) for p in others)
subprocess.run(['/usr/bin/openssl','genpkey','-algorithm','ED25519','-out',path],check=True)
os.chmod(path,0o600)
msg=Path(path).with_suffix('.message')
msg.write_bytes(message(domain,json.loads(raw)))
pub=subprocess.check_output(['/usr/bin/openssl','pkey','-in',path,'-pubout','-outform','DER'])[-32:].hex()
sig=subprocess.check_output(['/usr/bin/openssl','pkeyutl','-sign','-inkey',path,'-rawin','-in',str(msg)]).hex()
print(json.dumps({'public':pub,'signature':sig}))
"""
        outputs = []
        for i, uid in enumerate(uids):
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.addCleanup(parent.close)
            p = self.launch(uid, ["-c", script, str(code_dir), paths[i], canonical(paths),
                                  domain, canonical(command)], child)
            out, err = p.communicate(timeout=10)
            self.assertEqual(p.returncode, 0, err.decode())
            outputs.append(json.loads(out))
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(parent.close)
        verifier = """
import os,sys,json
sys.path.insert(0,sys.argv[1])
from constitutional import root_signatures
paths,domain,raw,keys=sys.argv[2:]
assert all(not os.access(p,os.R_OK) for p in json.loads(paths))
cmd=json.loads(raw)
records=json.loads(keys)
root={'members':{str(i):v['public'] for i,v in enumerate(records)}}
signatures={str(i):v['signature'] for i,v in enumerate(records)}
three={k:signatures[k] for k in ('0','1','2')}
two={k:signatures[k] for k in ('0','1')}
assert root_signatures(root,domain,cmd,three)
assert not root_signatures(root,domain,cmd,two)
assert not root_signatures(root,domain,dict(cmd,synthetic=False),three)
"""
        p = self.launch(65524, ["-c", verifier, str(code_dir), canonical(paths), domain,
                                canonical(command), canonical(outputs)], child)
        _, err = p.communicate(timeout=15)
        self.assertEqual(p.returncode, 0, err.decode())


if __name__ == "__main__":
    unittest.main()
