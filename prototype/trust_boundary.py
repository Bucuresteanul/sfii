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
import sys
import tempfile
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


def witness_step(path, request):
    anchor = strict_load(Path(path).read_text(encoding="utf-8"))
    if (set(anchor) != {"seq", "head"} or type(anchor["seq"]) is not int
            or anchor["seq"] < 0 or not valid_tag(anchor["head"])):
        raise IntegrityError("invalid retained checkpoint")
    if request == {"op": "get"}:
        return anchor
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
    retain(path, {"seq": view["seq"], "head": view["head"]})
    return {"ok": True}


def witness_loop(channel, path):
    with channel:
        channel.settimeout(10)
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


def serve_one(store, agent, witness):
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


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "witness":
        raise SystemExit("usage: trust_boundary.py witness FD CHECKPOINT")
    witness_loop(socket.socket(fileno=int(sys.argv[2])), sys.argv[3])
