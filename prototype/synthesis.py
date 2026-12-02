"""Synthetic report aggregation; no model calls or decision authorization.

The trusted orchestrator supplies the expected roster and collected reports.
Agent labels are not authenticated identities. All findings remain unverified.
"""
from authority_store import canonical, digest
from policy_gate import check_agent_revision


def synthesize(snapshot, roster, reports):
    if (not isinstance(roster, (tuple, list)) or not roster
            or not all(isinstance(a, str) and a.strip() for a in roster)
            or len(set(roster)) != len(roster)
            or not isinstance(reports, dict) or set(reports) != set(roster)):
        raise ValueError("incomplete or invalid report roster")
    import json
    baseline = snapshot["envelope"]
    proposal = json.loads(canonical(baseline))
    votes = {"support": 0, "oppose": 0, "uncertain": 0}
    report_refs = []
    for agent in roster:
        report = reports[agent]
        if (not isinstance(report, dict) or set(report) != {"position", "evidence", "dissent"}
                or not isinstance(report["position"], str) or report["position"] not in votes
                or not isinstance(report["evidence"], list) or not isinstance(report["dissent"], list)):
            raise ValueError("malformed report")
        votes[report["position"]] += 1
        report_refs.append({"agent": agent, "digest": digest(report)})
        proposal["evidence"].extend(report["evidence"])
        for d in report["dissent"]:
            if (not isinstance(d, dict) or set(d) != {"severity", "summary"}):
                raise ValueError("agent dissent cannot assign source or resolution")
            proposal["dissent"].append({"source": agent, "severity": d["severity"],
                                       "summary": d["summary"], "resolved": False})
    if check_agent_revision(baseline, proposal):
        raise ValueError("invalid research revision")
    severe = [d for d in proposal["dissent"]
              if d["severity"] in {"high", "critical"} and d.get("resolved") is not True]
    package = {"decision_id": baseline["decision_id"], "base_version": snapshot["version"],
               "base_digest": digest(baseline), "reports": report_refs, "votes": votes,
               "dissent": proposal["dissent"], "requires_escalation": bool(severe),
               "authorization": "NONE"}
    package_hash = digest(package)
    proposal["evidence"].append({"ref": "synthetic-review-sha256:" + package_hash,
                                 "classification": "INFERENCE"})
    if check_agent_revision(baseline, proposal):
        raise ValueError("invalid synthesized package reference")
    # Detach returned data from untrusted input references.
    return json.loads(canonical({"proposal": proposal, "human_review_package": package,
                                 "package_hash": package_hash}))
