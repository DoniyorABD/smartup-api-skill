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

Remaining Phase 3A work includes deployment-owned authorization and revocation, persistent shared incident state, and private evidence review. Phase 3B remains blocked by the [organization isolation incident](org-isolation-and-suspension.md). Follow the [clearance architecture](live-verification-architecture.md) before considering live verification.
