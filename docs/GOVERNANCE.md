# Governance Model

**Status:** Proposed  
**Purpose:** Translate Sovereign Human Authority into enforceable decision controls.

---

## Decision Classes

### D0 — Informational

Examples:
- summarize public material
- classify documents
- draft options

Default:
- no special approval
- no external side effect

### D1 — Reversible Operational

Examples:
- create a draft
- organize internal files
- schedule a non-binding internal task

Default:
- delegated authority may be sufficient
- action must be reversible
- audit required

### D2 — Material but Reversible

Examples:
- publish approved material
- send consequential outreach
- change a non-critical system configuration

Possible controls:
- SHA approval
- second confirmation
- trusted-device confirmation
- explicit rollback path

### D3 — High Consequence

Examples:
- material financial commitment
- binding contract action
- governance change
- transfer of sensitive information
- persistent privileged access

Proposed controls:
- SHA authorization
- cooling-off
- second-human confirmation
- trusted-device confirmation
- multi-signature where appropriate
- independent verification
- full audit record

### D4 — Sovereign / Irreversible

Examples:
- ownership transfer
- permanent governance change
- high-value asset transfer
- key-root replacement
- succession activation

Proposed controls:
- highest human threshold
- no autonomous execution
- explicit legal / governance process
- multi-party authorization
- delay / challenge window where lawful and practical
- independent verification
- recovery plan

---

## Cooling-Off

Cooling-off is intended to reduce:

- manipulation under urgency
- impulsive irreversible action
- compromised-session risk
- social engineering

It should not be universal.

Use it where delay reduces risk more than it destroys value.

---

## Second-Human Confirmation

A second human is not automatically a rubber stamp.

The second confirmer should receive:

- the proposed action
- material evidence
- main dissent
- key risks
- what becomes irreversible
- scope of authorization

---

## Trusted-Device Confirmation

Device confirmation is an additional factor, not sovereign authority.

It can help prove that approval came through an expected control channel.

It cannot prove that:

- the person understood the decision
- the device is uncompromised
- the evidence is correct

---

## Multi-Signature Governance

Multi-signature control may be useful for:

- asset movement
- root governance changes
- high-privilege key operations
- emergency control

But signature count is not legitimacy.

A compromised or captured signer set can still make a bad decision.

SFII therefore treats multi-signature as one control inside a broader governance process.

---

## DAO Elements

DAO-like mechanisms may be useful for:

- transparent proposals
- voting rules
- quorum
- delegation
- time locks
- auditability

SFII does not assume public-token governance.

A family governance system may use cryptographic governance without creating a speculative token or public DAO.

---

## Authorization Record

A consequential authorization should be able to answer:

- who authorized
- what exactly was authorized
- under which policy version
- decision class
- evidence package hash / reference
- dissent presented
- time
- expiry
- required co-approvers
- permitted execution channel
- result
- verification

---

## Governance Failure Modes

- approval fatigue
- rubber-stamp second approver
- emergency bypass becoming normal
- authority creep
- key-person dependency
- family capture / coercion
- silent policy change
- AI manipulation of framing
- inaccurate identity / role data
- unusable recovery process

Governance design must account for these explicitly.

## Constitutional resilience — synthetic D3 reference

The experimental root contains four distinct Ed25519 public keys, separate from the operational identity/device keys. A single root signer or a current operational identity plus its device may freeze the entire operational registry and invalidate/cancel readiness or pending recovery. This is a deny-only power, not a grant. Recovery of both operational roles requires 3-of-4 root signatures in each of two stages, fresh replacement key possession proofs, exact state/policy/registry/root binding, a 120-second challenge window and expiry at 900 seconds. The root membership and threshold are immutable in this reference implementation, even by unanimous vote. Cancelled prospective recovery keys are retired. These are synthetic experimental parameters, not adopted constitutional rules. No execution capability exists.

## D4 — proposed sovereign change procedure (design only)

D4 includes any root replacement, constitutional amendment, changes to succession or ultimate authority, and other irreversible changes. The D3 credential recovery protocol must never classify, approve or execute D4. No D4 endpoint, transition or execution capability is authorized here.

1. **Classify and freeze.** An independent human governance review determines D4; freeze affected authority/transactions and prohibit automated downgrading or use of D3 recovery to change root membership, quorum or legal roles.
2. **Prepare the exact proposal.** Canonical record: unique proposal ID, prior constitutional epoch and digest, exact successor text/key roster, effects, legal basis, named human decision makers, evidence and dissent, conflict-of-interest disclosures, alternatives, expiry and recovery/continuity plan. Preserve the old constitution and root history.
3. **Independent legitimacy review.** Confirm identity, capacity, consent, applicable legal authority, succession conditions and separation of custodians; independent human/legal and technical reviewers examine coercion, capture, minority objections and replacement-key possession. Keys alone do not prove legitimacy. Unresolved material objections block progression.
4. **Separate human approval channels.** Require the actual SHA and the independent human constitutional authority determined by an adopted family constitution, not merely the existing technical root. Require appropriate old-root quorum evidence when available, distinct successor custodian possession proofs, and independent verification of the signed proposal. The existing root alone, even unanimously, cannot amend itself. Exact human thresholds, substitute/succession rules and veto rights must be ratified before any D4 implementation; no implicit defaults.
5. **Challenge and final approval.** A constitutionally ratified delay (not the D3 fixture's 120 seconds), independent notice, objection/cancellation channel, expiry, fresh final approvals bound to the same proposal and old/new epochs, no unresolved material evidence change. A restrictive veto freezes only; it cannot appoint a successor or change authority.
6. **Offline handover, not automated execution.** Humans independently verify the signed manifest and retained old/new checkpoint; only a separately authorized future offline provisioning ceremony could establish a successor root. No code in this PR performs it. Retire old credentials; preserve historical audit and require independent reconstruction/checkpoint verification before any new D3 cycle. Never overwrite or silently roll back the old constitutional record.
7. **Loss or compromise of the old root.** If the old root lacks quorum or appears captured, fail closed. An independently ratified legal/human succession process outside the compromised root must establish legitimacy and a new trust anchor; do not lower quorum, substitute the AI, or fabricate signatures. Preserve old records and uncertainty. This path is a design obligation, not a tested recovery feature.

D4 acceptance requires independent adversarial review, complete identity/legal governance rules, signed old/new manifests, independent off-host checkpoints, no unilateral expansion of power, and separate human authorization before implementing any real transition. Root collusion at quorum and denial-of-service by a veto holder remain material risks; distributed custody, independent human oversight and succession rules must address them. SHA remains human, not a cryptographic quorum.
