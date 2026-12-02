"""Linux reference boundary: private Unix socketpairs, no object deserialization.

A trusted supervisor owns the AuthorityStore and dispatches agent packets solely
to submit(). A separate witness receives checkpoint metadata, never keys.
The supervisor MUST isolate UIDs and descriptors and remain the sole writer.
This is not a network service or a general-purpose sandbox.
"""
import json
import os
import re
import socket
import subprocess
import shutil
import sys
import tempfile
import threading
from pathlib import Path

from authority_store import GENESIS, LIMIT, IntegrityError, canonical, strict_load

TAG = re.compile(r"[0-9a-f]{64}")


def valid_tag(value):
    return isinstance(value, str) and TAG.fullmatch(value) is not None


def send(channel, obj):
    data = canonical(obj).encode("utf-8")
    if len(data) > LIMIT:
        raise ValueError("packet too large")
    if channel.send(data) != len(data):
        raise IntegrityError("incomplete packet")


def receive(channel):
    data, _, flags, _ = channel.recvmsg(LIMIT)
    if not data:
        raise EOFError("channel closed")
    if flags & socket.MSG_TRUNC:
        raise ValueError("oversized packet")
    return strict_load(data.decode("utf-8"))


def retain(path, obj):
    """Atomic replacement plus file and directory fsync; witness owns directory."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".checkpoint-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(canonical(obj))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def provision_witness(path):
    """Explicit trusted provisioning; never auto-reset a missing witness."""
    path = Path(path)
    if path.exists():
        raise FileExistsError(path)
    retain(path, {"seq": 0, "head": GENESIS})


def _raw_prepared(path):
    marker = Path(str(path) + ".prepared")
    if not marker.exists():
        return None
    record = strict_load(marker.read_text(encoding="utf-8"))
    if not _valid_prepare(record):
        raise IntegrityError("invalid prepared marker")
    return record


def _resolution(path, original):
    marker = Path(str(path) + ".incident-" + original["id"])
    if not marker.exists():
        return None
    record = strict_load(marker.read_text(encoding="utf-8"))
    if (set(record) != {"original", "replacement"} or record["original"] != original
            or not _valid_prepare(record["replacement"])
            or record["replacement"]["pre"] != original["pre"]
            or record["replacement"]["id"] == original["id"]):
        raise IntegrityError("invalid incident resolution marker")
    return record


def _prepared(path):
    original = _raw_prepared(path)
    if original is None:
        return None
    resolution = _resolution(path, original)
    return resolution["replacement"] if resolution else original


def _valid_prepare(record):
    if not isinstance(record, dict) or set(record) != {"pre", "tip", "id", "request_hash"}:
        return False
    for name in ("pre", "tip"):
        value = record[name]
        if (not isinstance(value, dict) or set(value) != {"seq", "head"}
                or type(value["seq"]) is not int or value["seq"] < 1
                or not valid_tag(value["head"])):
            return False
    return (record["tip"]["seq"] == record["pre"]["seq"] + 1
            and isinstance(record["id"], str)
            and re.fullmatch(r"[0-9a-f]{32}", record["id"]) is not None
            and valid_tag(record["request_hash"]))


def witness_step(path, request):
    anchor = strict_load(Path(path).read_text(encoding="utf-8"))
    if (set(anchor) != {"seq", "head"} or type(anchor["seq"]) is not int
            or anchor["seq"] < 0 or not valid_tag(anchor["head"])):
        raise IntegrityError("invalid retained checkpoint")
    prepared = _prepared(path)
    if request == {"op": "get"}:
        return anchor
    if request == {"op": "prepared"}:
        return {"record": prepared}
    if request == {"op": "original_prepare"}:
        return {"record": _raw_prepared(path)}
    if set(request) == {"op", "record"} and request["op"] == "resolve_prepare":
        # Private trusted supervisor channel. The supervisor validates dual
        # signatures; the witness retains both branches without claiming abort.
        record = request["record"]
        original = _raw_prepared(path)
        if (not isinstance(record, dict) or set(record) != {"original", "replacement"}
                or original is None or record["original"] != original
                or original["pre"] != anchor or not _valid_prepare(record["replacement"])
                or record["replacement"]["pre"] != anchor
                or record["replacement"]["id"] == original["id"]):
            return {"ok": False}
        previous = _resolution(path, original)
        if previous is not None:
            return {"ok": previous == record}
        retain(Path(str(path) + ".incident-" + original["id"]), record)
        return {"ok": True}
    if set(request) == {"op", "record"} and request["op"] == "prepare":
        record = request["record"]
        if not _valid_prepare(record) or record["pre"] != anchor:
            return {"ok": False}
        if prepared is not None:
            if prepared["tip"]["seq"] > anchor["seq"]:
                return {"ok": prepared == record}
            if prepared["tip"]["seq"] == anchor["seq"] and prepared["tip"] != anchor:
                return {"ok": False}
        retain(Path(str(path) + ".prepared"), record)
        return {"ok": True}
    if set(request) != {"op", "view"} or request["op"] != "advance":
        return {"ok": False}
    view = request["view"]
    if (not isinstance(view, dict)
            or set(view) != {"anchor_seq", "anchor_tag", "seq", "head"}
            or type(view["anchor_seq"]) is not int
            or view["anchor_seq"] != anchor["seq"]
            or view["anchor_tag"] != anchor["head"]
            or type(view["seq"]) is not int or view["seq"] < anchor["seq"]
            or not valid_tag(view["head"])
            or (view["seq"] == anchor["seq"] and view["head"] != anchor["head"])):
        return {"ok": False}
    if prepared is not None:
        if prepared["tip"]["seq"] > anchor["seq"]:
            if prepared["pre"] != anchor or prepared["tip"] != {"seq": view["seq"], "head": view["head"]}:
                return {"ok": False}
        elif prepared["tip"]["seq"] == anchor["seq"] and prepared["tip"] != anchor:
            return {"ok": False}
    retain(path, {"seq": view["seq"], "head": view["head"]})
    return {"ok": True}


def witness_loop(channel, path):
    with channel:
        channel.settimeout(None)
        while True:
            try:
                request = receive(channel)
            except EOFError:
                return
            send(channel, witness_step(path, request))


def sync_checkpoint(store, witness):
    """Check independent retained prefix before advancing its tip.
    The witness compares opaque authenticated tags, not journal MACs itself.
    It trusts the supervisor's verified view and private channel.
    """
    send(witness, {"op": "get"})
    anchor = receive(witness)
    if (set(anchor) != {"seq", "head"} or type(anchor["seq"]) is not int
            or anchor["seq"] < 0 or not valid_tag(anchor["head"])):
        raise IntegrityError("invalid witness response")
    view = store.checkpoint_view(anchor["seq"])
    if view["anchor_tag"] != anchor["head"] or view["seq"] < anchor["seq"]:
        raise IntegrityError("checkpoint rollback or divergence")
    send(witness, {"op": "advance", "view": view})
    if receive(witness) != {"ok": True}:
        raise IntegrityError("witness refused checkpoint")


def _serve_one(store, agent, witness):
    """One bounded request; no success reply before checkpoint acknowledgement.
    If post-commit witnessing fails, state may have changed: stop, do not retry
    blindly. Reconcile against the retained witness before resuming.
    """
    agent.settimeout(3)
    witness.settimeout(3)
    sync_checkpoint(store, witness)
    try:
        raw = receive(agent)
        result = store.submit(canonical(raw))
    except (ValueError, UnicodeError, RecursionError):
        # Record a generic malformed transport request, never its raw payload.
        result = store.submit("{}")
    sync_checkpoint(store, witness)
    send(agent, result)
    return result


def launch_isolated(uid, args, endpoint):
    """Trusted supervisor helper for Linux reference tests.

    Args and interpreter are selected by the trusted supervisor. Only the
    designated socket is inherited. No claim of filesystem/network sandboxing
    beyond UID/DAC and no-new-privileges is made.
    """
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("Linux privileged supervisor required")
    if type(uid) is not int or uid <= 0 or uid >= 2**31:
        raise ValueError("non-root UID required")
    setpriv = shutil.which("setpriv", path="/usr/bin:/bin")
    if not setpriv:
        raise RuntimeError("setpriv unavailable")
    try:
        return subprocess.Popen(
            [setpriv, "--reuid=" + str(uid), "--regid=" + str(uid),
             "--clear-groups", "--no-new-privs", sys.executable, "-I", *args],
            close_fds=True, pass_fds=(endpoint.fileno(),), cwd="/",
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    finally:
        endpoint.close()


class BoundarySession:
    """Single-writer reference supervisor; latch closed after uncertain failure.

    A new session requires explicit trusted reconciliation. The latch is
    in-memory only, not a durable recovery protocol.
    """
    def __init__(self, store, witness, *, recovery=None):
        self._store = store
        self._witness = witness
        if recovery is not None and (recovery.store is not store or recovery.witness is not witness):
            raise ValueError("recovery must share trusted store and witness")
        self._recovery = recovery
        self.failed = False
        self._lock = threading.Lock()

    def handle(self, agent):
        with agent, self._lock:
            if self.failed:
                raise IntegrityError("session latched closed")
            try:
                if self._recovery is None:
                    return _serve_one(self._store, agent, self._witness)
                agent.settimeout(3)
                packet = receive(agent)
                if set(packet) != {"request_id", "request"} or not isinstance(packet["request"], dict):
                    raise ValueError("invalid recovery packet")
                result = self._recovery.submit(packet["request_id"], canonical(packet["request"]))
                send(agent, result)
                return result
            except BaseException:
                self.failed = True
                raise


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "witness":
        raise SystemExit("usage: trust_boundary.py witness FD CHECKPOINT")
    witness_loop(socket.socket(fileno=int(sys.argv[2])), sys.argv[3])
