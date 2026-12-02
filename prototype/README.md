# SFII Reference Prototype

**Status:** Research prototype  
**Language:** Python standard library; public-key mode also requires system OpenSSL (Ed25519)  
**External side effects:** None

This research prototype tests bounded governance properties, including:

> Can a proposed decision envelope weaken SFII's baseline controls without being detected?

The answer should be **no** for the cases currently encoded.

---

## What It Does

`policy_gate.py` reads a JSON decision envelope and returns:

- `PASS` when no encoded baseline violation is detected
- `BLOCK` with explicit reasons when the policy is weaker than the baseline

The current gate checks:

- known decision class
- mandatory controls for D2 / D3 / D4
- bounded execution scope
- execution expiry
- unresolved high / critical dissent at authorization time

---

## What It Does Not Do

It does not:

- execute transactions
- authenticate humans
- establish production human signatures or hardware attestation
- enforce cooling-off time
- validate device identity
- validate the full JSON Schema
- connect to external services
- prove SFII security
- make a family decision

Those belong to later milestones.

---

## Run

From this directory:

```bash
python policy_gate.py ../specs/example-d3-synthetic.json
```

Expected result:

```text
PASS
No baseline governance violation detected by this reference gate.
```

---

## Tests

```bash
python -m unittest -v test_policy_gate test_authority_store test_recovery test_authorization test_cryptographic_authority test_constitutional
```

The initial test set covers:

- valid D3 baseline
- attempted removal of second-human confirmation
- execution without scope
- execution without expiry
- unresolved critical dissent
- invalid decision class

See [Verification Plan](../docs/VERIFICATION-PLAN.md) for the broader architecture test program.

---

## Security Boundary

A `PASS` means only:

**this small reference gate did not detect one of the governance violations it currently knows how to test.**

It does not mean an action is safe, authorized, correct or production-ready.

## Linux reference boundary

The existing store is exposed to an untrusted process only through a private, bounded JSON Unix socketpair. The trusted supervisor and separate checkpoint witness use different Linux identities; the agent has no custody keys or authority endpoint. The witness retains only checkpoint metadata. On a dedicated disposable Linux test environment with sudo and util-linux setpriv, run:

```bash
sudo -n env SFII_REQUIRE_ISOLATION=1 "$(command -v python)" -m unittest -v test_trust_boundary
````

Do not run privileged unreviewed code on a personal or production machine. CI uses ephemeral Linux runners and synthetic data only. This is a local reference boundary, not a general sandbox, operational custody service or real authorization system. The witness detects divergence from retained checkpoint metadata but trusts the custodian's authenticated journal view. See [Verification Record](./VERIFICATION.md) for limitations.

## Synthetic continuity and synthesis

`Recovery` adds authenticated durable intentions, request IDs, reconciliation and exact-anchor backup restoration. The optional recovery mode of `BoundarySession` accepts a JSON packet containing only `request_id` and `request`. It never exposes backup or recovery commands to the agent. Use only a sole trusted writer, and provision explicitly. Never blindly retry after an uncertain outcome. `synthesis.py` aggregates a complete synthetic roster and preserves severe dissent even when outvoted; the resulting package is advisory only. See the verification record for remaining failure modes and boundaries.

## Synthetic authorization lifecycle

`authorization.py` models D3 only. Provision distinct fixture credentials and device credentials, a trusted clock, and a timing policy; issue signed commands through `Recovery.authorize`. The existing `Recovery.transition` handles research-stage authority transitions. Neither path grants execution. The witness prepares the prospective journal tip before an authority commit. If a prepared operation has no retained receipt, reconciliation stops at INDETERMINATE_PREPARED; never auto-replay. The stored ready state and historical receipts are not current permissions. A fresh assessment is required even for synthetic readiness. See verification limitations.

## Synthetic public-key mode

Provision a fresh synthetic D3 envelope with the validated public `credential_registry` at genesis. Do not copy private keys into the store or verifier. `PublicAuthorization` reuses the existing lifecycle; `Recovery.govern` handles dual-signed review, rotation and revocation. Rotation requires proofs of possession from both replacement keys. `Recovery.resolve_indeterminate` accepts only an explicit dual-signed QUARANTINE_UNCERTAIN decision bound to the exact marker, current state, policy, registry and time. It writes a permanent unknown-outcome tombstone and invalidates affected cycles; uncertain credential changes freeze all credentials. It does not replay the original request. After a resolution crash, reconcile the retained receipt or remain blocked; never automatically resubmit. Existing HMAC fixtures continue only for envelopes without a public registry. Use disposable Linux CI only, not a personal or production machine. No executable authority or real family data.

## Synthetic constitutional resilience

At fresh trusted genesis, a synthetic D3 envelope may also pin a `constitutional_root` containing four distinct Ed25519 public keys, threshold 3, delay 120 and TTL 900. Existing envelopes without a root retain their previous behavior; no implicit root migration. `ConstitutionalAuthority` and `Recovery.constitutional` support deny-only emergency freeze, root proposal and delayed confirmation with new-key possession. Root quorum can authorize the existing quarantine path using an exact-marker root-bound command; missing credentials are not silently restored. Never attempt real operations or use production keys. D4 and root replacement are not supported by any executable transition. Read [Governance](../docs/GOVERNANCE.md) and [Verification](VERIFICATION.md) for design and limitations.
