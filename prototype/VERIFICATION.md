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
