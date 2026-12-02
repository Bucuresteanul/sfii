# Reference Architecture

**Status:** Proposed architecture  
**Maturity:** Research / concept

The architecture intentionally separates intelligence from authority and authority from execution.

---

## Layer 0 — Human Governance

Defines:

- who has authority
- succession rules
- decision classes
- approval thresholds
- emergency powers
- revocation
- conflict resolution

This layer is sovereign.

AI can advise on governance changes but cannot authorize its own authority expansion.

---

## Layer 1 — Policy & Authorization

Machine-readable policies translate governance into enforceable controls.

Examples:

- which roles can approve which decision classes
- when a cooling-off period applies
- when second-human confirmation is required
- what requires multi-signature approval
- what execution scopes are reversible
- which devices or channels are trusted
- expiry of delegated authority

**Design requirement:** policy should be inspectable and versioned.

---

## Layer 2 — Orchestration

The orchestrator:

- decomposes tasks
- selects models / agents
- enforces independence where required
- routes evidence
- collects outputs
- preserves dissent
- applies decision protocol
- blocks unauthorized execution

The orchestrator is not sovereign.

A compromised orchestrator should not be able to grant itself higher authority.

---

## Layer 3 — Independent AI Assembly

The assembly may contain:

- general reasoning agents
- domain specialists
- skeptical reviewers
- red-team agents
- legal / financial / technical specialists
- forecasting agents
- evidence auditors
- synthesis agents

### Independence requirement

“Multiple agents” only adds value when failure modes are not fully correlated.

Diversity may require differences in:

- model family
- provider
- prompt
- role
- evidence subset
- method
- sampling
- temporal snapshot

---

## Layer 4 — Evidence & Research

Stores or references:

- primary sources
- records
- documents
- structured data
- external research
- timestamps
- source provenance
- confidence / uncertainty
- superseded evidence

Evidence is not rewritten merely because a later interpretation changes.

---

## Layer 5 — Family Memory & Knowledge

Canonical memory should distinguish:

- source facts
- family decisions
- preferences
- policies
- entities and relationships
- institutional history
- lessons learned
- unresolved questions
- superseded beliefs

### Memory rule

Correction should preserve history:

**prior state → new evidence → update reason → current state**

Do not silently mutate the past.

---

## Layer 6 — Execution Gateway

Execution tools may include:

- communications
- document workflows
- scheduling
- finance systems
- research services
- repositories
- approved business applications

Execution is isolated behind a permission gateway.

The gateway should enforce:

- least privilege
- scope
- expiration
- rate / value limits
- human approval where required
- transaction verification
- audit logging
- emergency stop

---

## Layer 7 — Sovereign Infrastructure

Proposed sovereign components may include:

- dedicated servers
- encrypted storage
- local inference
- family identity and key infrastructure
- canonical policy store
- audit store
- secrets management
- backups
- recovery systems

A dedicated-server model in Romania is one infrastructure option under evaluation, not an implemented claim.

---

## Layer 8 — External Intelligence

Third-party cloud models and services can provide:

- frontier reasoning
- specialist capability
- search
- data feeds
- elastic compute
- redundancy
- comparative judgment

The architecture should assume external providers can:

- change models
- change terms
- become unavailable
- drift in behavior
- fail
- be compromised

Critical family authority should therefore not depend on one provider.

---

# Trust Boundaries

At minimum, SFII should treat these as separate trust zones:

1. human identity / authority
2. policy engine
3. orchestrator
4. model providers
5. canonical memory
6. external evidence
7. execution connectors
8. cryptographic keys
9. audit system
10. backup / recovery

A single compromise should not automatically collapse every zone.

---

# Reference Flow

```mermaid
sequenceDiagram
    participant H as Human Authority
    participant P as Policy Engine
    participant O as Orchestrator
    participant A as AI Assembly
    participant E as Evidence Layer
    participant X as Execution Gateway
    participant L as Audit Log

    H->>P: Authorize bounded objective
    P->>O: Issue scope + decision class
    O->>A: Launch independent analyses
    A->>E: Retrieve / cite evidence
    A-->>O: Findings + dissent + uncertainty
    O-->>H: Recommendation package
    H->>P: Approve / reject / modify
    P->>X: Issue bounded execution authority
    X->>L: Record authorized action
    X-->>H: Execution result
    H->>L: Accept / reject outcome
```

---

# Architecture Test

A reference implementation should demonstrate that:

- an agent cannot grant itself execution authority
- recommendation can fail without corrupting evidence
- one provider can be removed without destroying canonical memory
- dissent survives synthesis
- policy changes are versioned
- execution authority expires
- revocation works
- audit records remain available after component failure

## Implemented reference boundary (PR #1 candidate)

The synthetic Linux reference supervisor owns the existing AuthorityStore, its two independent HMAC keys and the sole database writer. The agent runs under a distinct non-root UID, without supplementary groups or new privilege acquisition, and receives one private Unix SOCK_SEQPACKET endpoint. Only bounded JSON proposals are dispatched; no authority or execution endpoint is exposed. A second non-root UID retains a checkpoint in its own directory, outside the primary database. The supervisor verifies the journal and presents a verified prefix and tip to the witness, which refuses rollback relative to its retained anchor. A successful response is withheld until checkpoint acknowledgement; an uncertain failure latches the supervisor session closed.

This demonstrates local OS discretionary access control and protocol separation in the tested Linux environment. It does not isolate a compromised root/kernel, sandbox arbitrary network/filesystem access, independently authenticate the journal without trusting the supervisor, or implement real human authorization. The witness is separate process/file custody, not a separate machine or backup. No execution exists. See [prototype](../prototype/README.md) and [verification](../prototype/VERIFICATION.md).

## Implemented synthetic recovery and synthesis (PR #1 candidate)

The recovery coordinator records a separately retained authenticated intent before a research submission. The existing journal atomically commits the request ID, payload hash, decision state and receipt. The independent retained checkpoint must acknowledge the new journal tip before returning success. After interruption, reconciliation checks the pending intent, receipt, current tip and witness; it never automatically replays the operation. Exact-ID replay returns the original receipt, while a changed payload is rejected. Absence of a receipt is only absence in retained history: loss/rollback of an unacknowledged commit before independent observation remains indistinguishable from a precommit crash. Only a sole trusted writer may use recovery mode; direct legacy calls and authority transitions are not integrated in this protocol.

Authenticated SQLite copies are restored only to an absent primary and only at the exact retained witness/intent tip. The Linux test also places the copy under a separate UID. This is separate local custody, not off-host disaster recovery; keys, witness and intent must survive. No real execution exists.

The synthetic synthesis adapter uses a trusted expected roster, validates complete reports, binds report hashes, retains all prior and newly reported dissent, computes escalation separately from votes, and binds the human-review package hash into the research envelope. The package remains advisory; no actual AI model independence, source authentication or human-review interface has been established.

## Synthetic D3 authorization and witnessed preparation (PR #1 candidate)

The trusted authorization adapter uses distinct synthetic identity and device HMAC credentials for two configured roles. The primary records the exact action and reviewed envelope; the secondary confirms after a trusted-clock cooling interval, with signed issue time and request ID, expiry and state/policy binding. New research atomically invalidates an active cycle; unresolved severe dissent blocks it. Both configured roles can revoke under the synthetic policy. A fresh signed assessment records readiness or expiry; historical receipts are not current grants. The envelope stays in review with execution disabled; D4 and real execution are outside scope. Credentials model independent channels, not independent human signatures; the trusted host knows all keys. Timing values and revocation semantics are experimental, not constitutional defaults.

The existing Recovery coordinator now records authority operations with domain-separated receipts. Before SQLite commits, the existing independent witness persists the prospective journal tip and request binding. A confirmed receipt can be reconciled; an observed preparation without a receipt remains indeterminate and blocks resubmission. This deliberately sacrifices liveness for integrity. It cannot prove a database commit occurred merely from preparation, prevent simultaneous rollback of all copies, or recover the missing result without independent evidence. The witness is local and trusted, and no new infrastructure is introduced.

## Public-key authority and incident quarantine (PR #1 candidate)

The public-key mode reuses Authorization, AuthorityStore, Recovery and the existing witness. Trusted genesis pins the registry and role mapping to a synthetic D3 envelope. OpenSSL Ed25519 verifies domain-separated canonical Python JSON bytes with public keys only; the private-key signing fixture is outside the verifier. Four distinct role/device public keys are required. The credential epoch and whole registry hash are signed, along with exact state, policy, operation, request ID and issue time. Legacy HMAC lifecycle and stage transitions cannot authorize a public-registry envelope. Legacy fixture decisions without this registry retain the prior mode; journal and local intent integrity still use HMAC. The verifier process itself is not a hardware trust root.

Dual-current-credential governance changes the registry atomically, records a new epoch, retires old keys and requires replacement identity/device possession proofs for rotation. Revocation freezes further authorization; no unfreeze or lost-key recovery is implemented. Credential changes invalidate existing readiness. Separate Linux UID fixtures exercise signing and verification without private-key sharing; this is local discretionary access control, not protection from root/kernel compromise or a claim that two real humans hold the keys. The clock and timestamp remain trusted synthetic inputs. Production canonicalization, independently authenticated time, policy-defined emergency revocation, hardware/identity enrollment and succession remain open.

For INDETERMINATE_PREPARED, two current role/device signatures must authorize QUARANTINE_UNCERTAIN bound to the exact original marker, current state and policy. The witness durably retains original and replacement prospective tips. The store appends a distinct recovery event and permanent original-ID tombstone with outcome UNKNOWN_QUARANTINED, invalidates any prior lifecycle, and freezes all registry credentials when the unknown operation was a credential-governance change. It never asserts abort or replays the original operation. A crash during resolution before commit remains indeterminate and requires an explicit identical, still-fresh signed resolution to continue; an authenticated committed resolution receipt can be reconciled. The witness trusts its private supervisor channel; it does not independently check the human signatures. No rollback of an acknowledged tip is authorized. This reference sacrifices liveness when evidence or credentials are missing. Simultaneous host compromise, off-host recovery and uncertain-resolution commands that expire before retry remain blocked/unimplemented.

## Immutable recovery root (PR #1 candidate)

The existing AuthorityStore pins an optional synthetic constitutional root at genesis, validates distinct root/operational/retired keys, and protects it against research edits. ConstitutionalAuthority extends the existing public verifier, not a new store or service. One root key or current operational identity/device pair can only freeze; this increments the operational registry epoch, invalidates readiness, cancels pending recovery and retires its prospective keys. Recovery of both roles requires 3-of-4 signatures and four replacement-key possession proofs on both proposal and delayed confirmation; exact registry/root/state/policy/request/time binding and a persistent constitutional clock floor prevent stale commands. Stable role IDs, policy and root remain unchanged. The public-mode credential rotation also rejects root keys. A root quorum can resolve a missing prepared receipt through the same witnessed quarantine path, permanently forbidding the original request and freezing authority; unknown constitutional changes cancel/retire pending replacement keys. An acknowledged rollback is rejected by the existing retained witness. No root self-amendment or D4 execution exists. See Governance for the proposed offline human D4 process.

The 3-of-4 fixture tolerates loss of one root key, not two. A quorum can still collude to replace operational keys, and one root key may repeatedly deny availability. Local UID separation does not protect from a compromised privileged host. The witness trusts its private supervisor channel; no off-host consensus, human identity, independent timestamping or lost-root succession is demonstrated. An already prepared resolution whose signatures expire or disappear, divergent history, missing root quorum or simultaneous compromise of all retained records remains blocked.
