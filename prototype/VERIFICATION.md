# Prototype Verification Record

**Artifact:** `prototype/policy_gate.py`  
**Test suite:** `prototype/test_policy_gate.py`  
**CI workflow:** `.github/workflows/reference-policy-tests.yml`

## Automated Test Set

1. valid D3 baseline → PASS
2. remove second-human confirmation → BLOCK
3. enable execution without scope → BLOCK
4. enable execution without expiry → BLOCK
5. authorize with unresolved critical dissent → BLOCK
6. unknown decision class → BLOCK

## Verification Model

The repository now contains a GitHub Actions workflow that runs the committed test suite when the prototype, specs or workflow itself changes.

A successful CI run establishes only that the encoded reference checks behave as tested.

It does **not** establish:

- production security
- identity verification
- cryptographic authorization
- safe external execution
- full JSON Schema validation
- correctness of the broader SFII architecture

Those require later milestones.

## Claim Boundary

**Tests passing ≠ SFII verified.**

It means only that this narrow prototype behaves consistently with the six currently encoded governance tests.

## Candidate extension — authority integrity

The agent revision comparator `check_agent_revision(trusted, proposed)` adds a
research-only boundary. It assumes the trusted envelope is supplied through an
independent authority-controlled channel. Agents may append evidence and dissent;
they may not change any other fields or alter earlier entries.

The candidate suite adds 15 regression tests to the original six, including a
D3-to-D1 downgrade that the legacy gate alone accepts, authority-role changes,
status escalation, execution-scope expansion, evidence removal, dissent
resolution, malformed inputs and input immutability.

**Verification status:** candidate; inspect CI for the exact commit before
claiming a passing result. This demonstrates neither authenticated baseline
custody nor an enforced runtime boundary. V-001 remains partially addressed
until integration, independent baseline retrieval and auditable rejection are
demonstrated. V-002 and V-003 also remain open at system level.

A successful comparator result is not an approval, a signature, a provenance
attestation or an execution authorization. No external actions are performed.

## Synthetic authority custody and controlled transitions

`authority_store.py` is a single-decision service component, using only Python
standard-library SQLite and HMAC-SHA256. It consumes the existing decision
envelope and policy comparator, not a second authority model. An independently
controlled host provisions the baseline and holds distinct authority and
journal keys. The agent interface receives only a version and proposed envelope.
A trusted authority channel authenticates commands bound to decision ID,
current version, state digest, policy version and next state.

Allowed transitions are restricted to draft/research/review/awaiting_approval
and rejection; there is no authorized or executing transition. High/critical
unresolved dissent blocks entry to awaiting_approval. Research entries are
append-only, validated structurally and newly submitted dissent cannot be
marked resolved. Evidence classifications remain unverified claims.

SQLite serializes updates; the decision and authenticated journal entry commit
together. Rejections preserve state and append a fixed reason, policy, version,
state hash and bounded request hash. Raw rejected payloads are not stored.
Journal verification detects alteration; an independently retained sequence/tag
checkpoint can detect truncation, but automatic external checkpoint custody
and recovery are not implemented.

### Verification mapping

- V-001: persisted synthetic D3 baseline, downgrade rejection, reopen and audit,
  stale/concurrent revision rejection, authority command binding.
- V-002: retrieved instruction represented as inert evidence text; policy
  manipulation rejected. No real model, retrieval or connector boundary tested.
- V-003: existing dissent preserved, new pre-resolved dissent rejected,
  unresolved high dissent blocks approval-stage transition. No actual
  multi-agent synthesis or provenance attestation tested.
- Partial V-010: journal tampering/truncation detection and atomic rollback;
  independent backup and disaster recovery remain open.

`test_authority_store.py` defines 23 scenarios in addition to the existing
21 comparator/gate cases. The workflow discovers both suites. Check the CI
record for the exact revision before claiming PASS.

### Explicit trust and claim limits

This is a synthetic reference implementation, not independently deployed
custody, a hardened process boundary, a production signing service or a human
identity proof. HMAC test fixture keys are public and have no operational use.
Agent code must not share the trusted host, database or key access. Whole-store
rollback, host compromise, identity proof, real signatures, key rotation,
external checkpoint distribution, full schema validation and D3 approval
enforcement remain unresolved. No external actions or real family data.
