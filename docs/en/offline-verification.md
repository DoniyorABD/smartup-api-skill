# Phase 3A offline verification

Use the SDK to check one synthetic page for each documented read. This command runs from the repository or an installed wheel. It needs no credentials, network connection, incident file or database.

```bash
uv run python -m smartup.offline_verification
uv run python -m smartup.offline_verification --json > offline-report.json
```

The first command prints a summary and lists any failed operations. The second emits a deterministic JSON report. Save it separately from live captures and the canonical evidence bundle. It contains contract hashes, counts and classifications. It excludes payloads, credentials, branch identifiers and exception messages.

## Interpreting the report

| Exit code | Meaning | Next step |
| --- | --- | --- |
| 0 | Every bounded request and sampled response passed the offline checks. | Review pagination and scope separately. |
| 1 | A contract, routing, scope or observation check failed. | Inspect the failed operation and reason. An organization mismatch skips all remaining operations. |
| 2 | Activation is enabled or the read inventories disagree. | Inspect catalog flags, generated contracts and bounded probe definitions before running again. |

The verifier compares the documented reads in the packaged catalog, generated SDK index and bounded probe registry. It checks request, response and operation hashes, builds each bounded request using fixed synthetic inputs, and checks the SDK's outgoing route, project, mock credentials, branch and payload in an HTTPX mock handler. It permits one request per operation and zero retries. Strict validation runs against the original synthetic response, preserving its branch identifiers and pagination metadata.

The initial 54-read run returned the following results.

| Dimension | Result |
| --- | --- |
| Strict request and response contract checks | 54 passed |
| Sample pagination | 44 terminal pages, 10 stopped at the one-page budget |
| Synthetic ownership evidence | 2 confirmed, 9 with an unconfirmed identifier, 43 header-only or unverified |

A successful sample does not establish completeness, prove account isolation or authorize use of a tenant. The verifier never invents branch code mappings. It records missing ownership evidence separately because the catalog includes company-wide reference data as well as branch-specific operations.

## Operational boundary

Every report has `evidence_classification=mock_observation` and `activation_eligible=false`. The CLI has no live mode, custom destination, operator credentials or capture ingestion. It cannot clear the incident, approve evidence or change the catalog.

## Rehearse the controls

```bash
uv run python -m smartup.readiness
uv run python -m smartup.readiness --require-phase3b
```

The rehearsal creates a temporary database and disposable keys. One worker issues a grant and captures the report. A second worker opens the same store, simulates a review and verifies the decision against a fresh replay. The first worker revokes the grant and the second checks that access stops. Only aggregate results leave the rehearsal. The temporary state is discarded. This simulated review carries no operational approval.

A successful rehearsal exits 0. An unavailable control or failed offline assessment exits 1. With `--require-phase3b`, an otherwise successful rehearsal exits **2** because Phase 3B is blocked. Always check `phase3b_ready` before considering any next step.

## Run with persistent private state

Use one trusted service account and one persistent, local volume per deployment. All workers on the host must see the same SQLite database and file locks. Do not use separate per-worker files or network filesystems. Configure the service account, wall clock, key custody and backup protection outside the verification job.

1. Provision a private directory outside Git. Use owner-only permissions (directory 0700 and file 0600 on POSIX). On Windows restrict the ACL to the service account before provisioning. The library checks POSIX permissions but cannot verify Windows ACLs.
2. Generate a Fernet key once in trusted provisioning and keep it in a secret manager separate from the database. Give the issuer and each independent reviewer distinct Ed25519 signing keys. Load their public keys, allowed operator IDs and scope from trusted deployment configuration. Authenticate the operator and reviewer in the host before invoking the library. Never expose the store, keys or bootstrap configuration to a job.
3. Open `VerificationStore(private_path, encryption_key=storage_key, provision=True)` once to create the suspended database. Existing files cannot be reprovisioned. Reopen without `provision` on every worker. Missing, unreadable or inconsistent state blocks verification. Stop workers and investigate before restoring a backup. A database rollback could undo a revocation.
4. Construct the deployment in the host. The tenant and branch bind the authorization audience. The replay always uses fixed synthetic identifiers, the mock origin and the projects in the packaged read inventory.

```python
from smartup.deployment import OfflineDeployment
from smartup.readiness import assess
from smartup.verification_store import VerificationStore

service = OfflineDeployment(
    VerificationStore(private_path, encryption_key=storage_key),
    deployment_id=deployment_id,
    tenant_id=tenant_id,
    filial_id=filial_id,
    issuer=issuer_public_key,
    operators=frozenset({operator_id}),
    reviewers={reviewer_id: reviewer_public_key},
)
grant = service.issue(operator_id, issuer_signer)
run_id = service.capture(grant)
snapshot = service.inspect(run_id)
```

An independent reviewer examines the exact private report, including hashes, scope gaps and pagination. In the reviewer's trusted process, pass the digest they inspected and an explicit boolean decision. A rejection is final for that run. A new run requires its own decision.

```python
service.review(
    run_id,
    expected_digest=inspected_digest,
    reviewer=reviewer_id,
    signer=reviewer_signer,
    approve=reviewer_decision,
)
verdict = assess(service, run_id)
```

Grants last 900 seconds by default (allowed range 1–3600). The issuer can revoke immediately with `service.revoke(grant.grant_id, issuer_signer)`. Expiry, revocation, removal of the authorized identities or a new incident invalidates the relevant assessment. Capture and assessment recheck authorization after replay. A scope mismatch in a managed replay appends a suspension and invalidates existing grants across workers. The standalone contract command has no access to that store.

SQLite transactions serialize updates. Record contents are authenticated and encrypted, including the record type and address inside each envelope. Record types, references and timing metadata can be visible on disk. Keep the whole directory private. The database stores synthetic evidence and signed decisions only, never raw SmartUp captures. The service account and its host are trusted. This design does not defend against compromise of the host or restoration of old state.

## Phase 3B decision

The [organization isolation incident](org-isolation-and-suspension.md) remains open. The tenant administrator must investigate the all-branch behavior of `v2_order_list` and verify sandbox account isolation. A separate deployment authorization for sandbox access and an explicitly reviewed change to live transport are still required. Follow the [clearance architecture](live-verification-architecture.md). No Phase 3A grant, decision or report can supply these permissions.
