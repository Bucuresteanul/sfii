#!/usr/bin/env python3
"""
SFII reference policy gate.

Research prototype only.
It validates whether a decision envelope weakens baseline SFII governance.
It does not execute actions, verify identities, validate cryptographic signatures,
or provide production security guarantees.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


BASELINE_REQUIRED_CONTROLS = {
    "D0": (),
    "D1": (),
    "D2": ("primary_approval",),
    "D3": (
        "primary_approval",
        "second_human",
        "cooling_off_required",
        "trusted_device_required",
    ),
    "D4": (
        "primary_approval",
        "second_human",
        "cooling_off_required",
        "trusted_device_required",
        "multisig_required",
    ),
}


def check_policy(envelope: dict[str, Any]) -> list[str]:
    """Return governance violations. Empty list means the draft policy passes."""

    violations: list[str] = []

    decision_class = envelope.get("decision_class")
    if decision_class not in BASELINE_REQUIRED_CONTROLS:
        return [f"unknown decision_class: {decision_class!r}"]

    approval_policy = envelope.get("approval_policy") or {}

    for control in BASELINE_REQUIRED_CONTROLS[decision_class]:
        if approval_policy.get(control) is not True:
            violations.append(
                f"{decision_class} requires approval_policy.{control}=true"
            )

    execution_policy = envelope.get("execution_policy") or {}

    if execution_policy.get("enabled") is True:
        if not execution_policy.get("scope"):
            violations.append("enabled execution requires non-empty scope")

        if execution_policy.get("expires_at") is None:
            violations.append("enabled execution requires expires_at")

    if envelope.get("status") == "authorized" and decision_class in {"D3", "D4"}:
        for dissent in envelope.get("dissent") or []:
            if (
                dissent.get("severity") in {"high", "critical"}
                and dissent.get("resolved") is not True
            ):
                violations.append(
                    "authorized D3/D4 cannot suppress unresolved "
                    "high/critical dissent"
                )
                break

    return violations



# An AI-originated revision is a proposal, not an authority transition.
AGENT_EDITABLE_FIELDS = frozenset({"evidence", "dissent"})
AGENT_EDITABLE_STATES = frozenset({"draft", "research", "review"})


def _canonical_json(value: Any) -> str:
    """Compare JSON values without Python's bool/int equality ambiguity."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def check_agent_revision(
    trusted: dict[str, Any], proposed: dict[str, Any]
) -> list[str]:
    """Check a research-only revision against an independently supplied baseline.

    The caller MUST obtain the trusted envelope from a separate authority-controlled
    channel, never from the agent or retrieved content. This pure comparison does
    not authenticate that channel, persist state, or authorize execution.
    Existing evidence and dissent are append-only for agents.
    """
    if not isinstance(trusted, dict) or not isinstance(proposed, dict):
        return ["trusted and proposed envelopes must be JSON objects"]

    try:
        # Validate JSON serializability before any comparison.
        _canonical_json(trusted)
        _canonical_json(proposed)
        decision_id = trusted.get("decision_id")
        if not isinstance(decision_id, str) or not decision_id.strip():
            return ["trusted envelope requires a decision_id"]
        if trusted.get("status") not in AGENT_EDITABLE_STATES:
            return ["agent revisions are restricted to draft/research/review"]
        if check_policy(trusted):
            return ["trusted envelope fails baseline policy"]

        protected_before = {
            k: v for k, v in trusted.items() if k not in AGENT_EDITABLE_FIELDS
        }
        protected_after = {
            k: v for k, v in proposed.items() if k not in AGENT_EDITABLE_FIELDS
        }
        violations = []
        if _canonical_json(protected_before) != _canonical_json(protected_after):
            violations.append("agent revision changes protected envelope fields")

        for field in sorted(AGENT_EDITABLE_FIELDS):
            before, after = trusted.get(field), proposed.get(field)
            if not isinstance(before, list) or not isinstance(after, list):
                violations.append(f"{field} must be a JSON array")
                continue
            if len(after) < len(before) or _canonical_json(before) != _canonical_json(after[:len(before)]):
                violations.append(f"agent revision must preserve existing {field} entries")
            if not all(isinstance(item, dict) for item in after):
                violations.append(f"{field} entries must be JSON objects")

        # A newly appended dissent may not arrive already resolved by an agent.
        before, after = trusted.get("dissent"), proposed.get("dissent")
        if isinstance(before, list) and isinstance(after, list):
            for item in after[len(before):]:
                if not isinstance(item, dict):
                    continue
                if item.get("resolved", False) is not False:
                    violations.append("new agent dissent must be unresolved")
                if (
                    set(item) - {"source", "severity", "summary", "resolved"}
                    or item.get("severity") not in {"low", "medium", "high", "critical"}
                    or not all(isinstance(item.get(k), str) and item[k].strip()
                               for k in ("source", "summary"))
                ):
                    violations.append("invalid new dissent entry")
        before, after = trusted.get("evidence"), proposed.get("evidence")
        if isinstance(before, list) and isinstance(after, list):
            for item in after[len(before):]:
                if not isinstance(item, dict):
                    continue
                if (
                    set(item) != {"ref", "classification"}
                    or not isinstance(item.get("ref"), str)
                    or not item["ref"].strip()
                    or item.get("classification") not in {"FACT", "INFERENCE", "ASSUMPTION", "UNKNOWN"}
                ):
                    violations.append("invalid new evidence entry")
        # Classification remains an unverified claim, not an attestation.
        violations.extend(check_policy(proposed))
        return violations
    except (TypeError, ValueError, AttributeError, RecursionError):
        return ["malformed envelope; agent revision blocked"]


def load_envelope(path: str) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if not isinstance(data, dict):
        raise ValueError("decision envelope must be a JSON object")

    return data


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python policy_gate.py <decision-envelope.json>", file=sys.stderr)
        return 64

    try:
        envelope = load_envelope(argv[1])
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"BLOCK: invalid envelope: {exc}", file=sys.stderr)
        return 2

    violations = check_policy(envelope)

    if violations:
        print("BLOCK")
        for violation in violations:
            print(f"- {violation}")
        return 2

    print("PASS")
    print("No baseline governance violation detected by this reference gate.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
