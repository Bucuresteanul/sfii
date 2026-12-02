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

`test_authority_store.py` defines 26 scenarios in addition to the existing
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

## 2026-12-02 — Linux trust boundary (PR #1)

Baseline `66444bf`: 47/47 verified by [run 46811877440](https://github.com/Bucuresteanul/sfii/actions/runs/46811877440).
First boundary candidate `11dd867`: [run 46814588322](https://github.com/Bucuresteanul/sfii/actions/runs/46814588322), logs verified 47/47 + 9/9, no skipped privileged tests.

The current candidate adds 12 privileged Linux tests overall. They exercise
the reusable isolated launcher, distinct non-root UIDs 65534 (agent) and 65533
(witness), cleared supplementary groups, no-new-privileges, private inherited
Unix SOCK_SEQPACKET channels, bounded strict JSON, filesystem and /proc access
denials, absence of an authority dispatch path, inert injected evidence,
dissent preservation, oversized/duplicate-key rejection, witness restart,
missing checkpoint refusal, valid-prefix rollback detection, precommit
witness outage and postcommit outage with response withheld and session
latched closed. The witness UID is also tested against custody key/DB access.

The checkpoint is retained atomically with file and directory fsync. The witness
checks an opaque previously retained journal tag against a transactionally
verified prefix supplied by the custodian. It cannot itself verify the HMAC
without its key, and is not independent of a compromised host/root/kernel.
The store and witness share a physical CI host. The supervisor must remain
the sole writer; the latch is volatile. A postcommit failure may leave a
committed but unacknowledged request; do not blindly retry. Recovery and
durable incident reconciliation remain open. No full resource/network sandbox,
availability guarantee, real human identity or production signing exists.

V-001: reference PASS (previous CI); V-002: stronger synthetic cross-process
boundary; V-003: stronger persistent dissent boundary, not actual synthesis;
V-010: separate retained-checkpoint rollback detection, not backup restoration
or post-execution reconstruction. Full acceptance remains open. See exact
candidate CI evidence and reviewer status in PR #1. Independent review is
mandatory before merge; self-review is not independent review.

## 2026-12-02 — Sovereign Recovery & Continuity (PR #1)

Baseline `a965f1c`: 59/59 verified in [run 46814947067](https://github.com/Bucuresteanul/sfii/actions/runs/46814947067). Initial recovery candidate `d58d1e8`: [run 46815862786](https://github.com/Bucuresteanul/sfii/actions/runs/46815862786) logs verified 63 ordinary + 12 privileged cases, all passed. Subsequent hardening adds three ordinary and one privileged case; the exact candidate CI record is recorded in PR #1.

Recovery uses an authenticated intent file (distinct synthetic HMAC key), the existing journal with atomic request receipts, the existing independent retained checkpoint, and a separately held authenticated SQLite snapshot. Tests kill actual worker processes before submission, inside the SQLite transaction, after commit and after witness acknowledgement; reconcile without automatic replay; test identical and conflicting request IDs, pending/missing/tampered intent, exact-anchor restore, stale/tampered/malformed copies, no overwrite and rollback after witness acknowledgement. A privileged Linux scenario uses the existing isolated agent IPC plus a third non-root backup UID and restores the primary without duplicating an accepted request.

V-003 synthetic case: nine reports support, one opposes with unique critical dissent. The deterministic complete-roster adapter preserves prior and new dissent, separates escalation from votes, stores a digest reference to the advisory human-review package, rejects missing reports and attempts to resolve or spoof dissent. It neither runs independent models nor authenticates their identities; report/package bodies are not independently archived by this adapter.

V-010 partial: crash/receipt reconciliation and authenticated local-copy reconstruction demonstrated; no execution record, full off-host disaster recovery, key recovery or physical independence. The journal and witness may be behind an unacknowledged commit; absence in retained history cannot establish absence against an attacker able to roll back the primary before independent acknowledgement. No automatic replay. A missing primary with pending intent deliberately blocks restore; recover the incident through a trusted process. Simultaneous compromise/rollback of all copies, compromised host, shared writer bypass, real human identity and non-research authority transitions remain outside this reference protocol. No production authorization. Independent review remains mandatory before merge.

## 2026-12-02 — Sovereign Authorization Lifecycle (PR #1)

Baseline `df282f6`: 79/79 verified in [run 46816220899](https://github.com/Bucuresteanul/sfii/actions/runs/46816220899). Candidate adds synthetic authorization tests; exact final head and log counts recorded in PR #1. Earlier lifecycle candidate `b4848e4` CI [run 46818400477](https://github.com/Bucuresteanul/sfii/actions/runs/46818400477) succeeded. Signed nonce and command freshness hardening at `6d62ad9` succeeded in [run 46818491886](https://github.com/Bucuresteanul/sfii/actions/runs/46818491886).

D3-only lifecycle: independent fixture identity labels, roles, HMAC credentials and device credentials, exact action and reviewed-state binding, signed request IDs and issue times, primary approval, second confirmation after cooling-off, expiry and revocation. New evidence invalidates an active cycle in the same research transaction. Severe unresolved dissent blocks start; legacy transitions cannot bypass a managed lifecycle. The signed issue time is a fixture claim checked against trusted clock and cooling boundary, not independently proven human signing time. HMAC verifier knows every key; no actual human identity, hardware attestation, asymmetric signatures, independently governed clock or D4 procedure exists. No readiness receipt is a current executable authorization; execution remains disabled and envelope stays in review.

Recovery uses the existing store, receipt journal, intent and witness. The witness persists a separate prospective-tip marker before commit; a lost receipt after prepare is indeterminate and blocks continuation. Postcommit recovery validates the receipt against that marker; no automatic replay. The marker is not a commit proof; explicit trusted reconciliation for an indeterminate prepare remains unimplemented. Ordinary research retains the previous recovery protocol. Local witness and primary share a host; simultaneous rollback or compromise of both, missing marker, independent key custody and real distributed consensus remain outside demonstrated guarantees. Single trusted writer assumption remains. No external actions, no infrastructure, no independent review claim. V-004/V-005/V-006/V-008 are synthetic reference evidence only; V-010 advances but is not complete. Independent review is mandatory before merge.

## 2026-12-02 — Sovereign Cryptographic Authority (PR #1)

Baseline `292c203`: 106/106 in [run 46818799031](https://github.com/Bucuresteanul/sfii/actions/runs/46818799031). First public-key candidate `249e2a85`: [run 46819686281](https://github.com/Bucuresteanul/sfii/actions/runs/46819686281), retrieved logs 104 ordinary + 14 mandatory privileged Linux tests, all OK. Replacement-key proof hardening at `5079ca94` succeeded in [run 46819752440](https://github.com/Bucuresteanul/sfii/actions/runs/46819752440). Exact final head and log counts recorded in PR #1.

Ed25519 public verification uses system OpenSSL, no custom signature algorithm. Test fixture signing is outside the verifier; two non-root UIDs generate private keys in separate directories and a third UID verifies public signatures without reading those private keys. Genesis role matching, whole-registry/epoch binding, signature domain/tamper rejection, signed-time freshness, dual-approved rotation with replacement-key proof, retired-key refusal, revocation freeze, and public-registry HMAC downgrade prevention are tested. Legacy HMAC fixtures and journal/intent HMAC integrity remain; the HMAC identity path is rejected for public-registry decisions. This is not hardware protection, real human identity, independent signing-time proof, cross-language canonicalization or protection against a compromised privileged host.

The witness retains both original and quarantine replacement branches. An explicit dual-signed command bound to the original marker and current state may append UNKNOWN_QUARANTINED and permanently forbid the original request ID, invalidate a prior cycle and freeze credentials if an uncertain registry mutation may have occurred. It does not claim abort and never executes the original. Tests cover missing second signature, resolution commit crash, precommit crash with explicit identical still-fresh resolution, invalidation of readiness and credential freeze. The witness trusts the supervisor's private channel, not an independently verified signature policy. A lost/expired resolution command, unavailable credentials or divergent history remains blocked. No key recovery/unfreeze, off-host disaster recovery, real execution or independent review is established. V-004/V-005/V-006 and V-010 advance only at reference level. Do not merge without truly independent review.

## 2026-12-02 — Sovereign Constitutional Resilience (PR #1)

Baseline `8a4005c`: 123/123 in [run 46820167181](https://github.com/Bucuresteanul/sfii/actions/runs/46820167181). Initial constitutional candidate `163e9bd`: [run 46822821554](https://github.com/Bucuresteanul/sfii/actions/runs/46822821554), retrieved logs 125 ordinary + 14 mandatory privileged Linux tests, all OK. Final candidate includes further old-key refusal, rollback after root recovery, uncertain root confirmation and separate-UID root quorum verification; exact head and counts in PR #1.

Reference tests cover immutable root at genesis, role/root separation, deny-only unilateral freeze, threshold failure, recovery after all operational keys and one root key are removed, delayed dual-stage confirmation and expiry, pre-signed confirmation refusal, exact replacement key binding, cancellation/retirement, persistent clock floor, root quorum quarantine after loss of operational keys, uncertain root recovery confirmation, witness-detected rollback, and public-only threshold verification with four separate root signing UIDs. The existing authenticated intent, journal and witness are reused. The root cannot self-amend or enable execution, but three colluding root keys can replace operational keys after the delay; a veto holder can deny availability. All credentials are synthetic, local and subject to privileged-host compromise. Human identity and actual custodial independence, root succession, off-host disaster recovery, trusted independent time and replacement of expired/lost resolution commands remain open. No D4 runtime exists; its proposed human/offline procedure is in Governance. No production authorization, no real data, no independent review; do not merge.
