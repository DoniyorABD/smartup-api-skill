# Phase 3B offline preflight

**Live verification remains suspended under `ORG-INC-FD98750B16B3`.** This rehearsal tests whether a proposed first read stays within its signed limits. It uses synthetic data, disposable keys and an isolated temporary database. It neither reads nor clears the operator's local incident file.

```bash
uv run python -m smartup.phase3b
```

The command takes no options for credentials, a target URL, a real administrator decision or live execution. Exit 0 means the mock exercise passed. Exit 1 signals a blocked rehearsal. Unknown arguments exit 2. For the separate operational hold check, `uv run python -m smartup.readiness --require-phase3b` continues to exit 2.

## Single-request smoke rehearsal

1. The [Phase 3A workflow](offline-verification.md) captures all 54 synthetic reads and simulates an independent reviewer signature over that report.
2. `OfflinePreflight.inspect_plan` constructs a private plan from the reviewed `price_type` contract and the current catalog. The plan includes the deployment, tenant, branch, operator, grant lifetime, active incident, report digest, synthetic identifiers and exact probe limits. Treat the deployment identifiers as the authorization audience. Only synthetic identifiers reach the mock handler.
3. A separate mock administrator signs the inspected plan digest through `record_mock_decision`. Affirmative decisions require explicit isolation, read-only access and synthetic-only scope. A denial is final for that run. The deployment issuer countersigns the decision through `countersign`. Signatures are scoped to this rehearsal. No operator or incident clearance is issued.
4. `exercise` checks the signed records and reserves one attempt in shared storage before invoking the mock SDK. A concurrent worker cannot spend that attempt again. A crash or failed request consumes it. The service rechecks the permit in the mock handler and before publishing the result. Expiry, revocation, a changed incident or invalid signatures block publication. A scope mismatch records a new suspension in the rehearsal store.
5. The command revokes the offline grant and discards the temporary database. The output contains only the smoke summary and the standing live blockers. The encrypted workflow records contain no raw response rows.

## Reading the result

| Field | Expected result |
| --- | --- |
| `smoke_mock_requests` | 1 additional request after the 54 Phase 3A samples |
| `operation` | `price_type` only, project `trade`, offset 0, limit 1, one page, zero retries |
| `live_requests` | 0 |
| `stop_reason` | `quota_floor` when the simulated balance falls from 21 to 20, otherwise `request_budget` for a larger balance |
| `scope_confidence` | `header_only_unverified` for the packaged company reference sample |
| `activation_eligible` and `phase3b_ready` | Both false, including after a successful rehearsal |

The mock handler returns one row from the packaged sample without changing the original fixture. The simulated quota is an input to the exercise. It is never a measurement of server capacity. The request tests routing and bounds. A company reference row cannot establish branch isolation.

## Rehearse all 54 reads

```bash
uv run python -m smartup.offline_campaign
```

This second command starts a fresh, isolated simulation. It first produces the 54-read Phase 3A baseline, then exercises one `price_type` smoke request and 53 follow-up requests against the mock SDK. The coverage count refers to distinct reads. The command sends zero live requests.

A new fixture or request can change without changing its schema. For this reason each Phase 3A record now carries a `mock_probe_digest` covering the synthetic example, route, project, bounded payload, headers and probe mode. Older private reports need a new capture and review. Do not edit them to fill in missing digests.

### Approval sequence

The disposable CLI generates separate test keys and simulates all roles. To test the workflow across trusted workers, use `OfflineCampaign` with the [private store](offline-verification.md) and a dedicated `rehearsal_marker` path. Initialize that synthetic file once with `canonical(store.load_incident())` in a private, isolated test directory. A missing, changed or inconsistent marker stops the batch. Never copy over an operator's incident file. The shared suspension stays active through every step.

1. Complete the single-request workflow with enough simulated quota. The full demonstration starts with 74 units. Each mock request uses one unit, leaving the 20-unit floor after 54 requests.
2. Call `stage(run, operations)` with an explicit ordered subset of the remaining reads. Duplicate, unknown, write and destructive operations are refused. Both company-wide order feeds require `company_feeds=True` in addition to their explicit selection. The full synthetic demonstration includes both to exercise their fixtures. The opt-in grants no sandbox access.
3. For each step in the table, inspect the private snapshot returned by `inspect_step(run, step)`. Pass that exact digest to `decide` with the designated signer, the reviewer identity for review steps and an explicit boolean decision. Each signature covers the preceding evidence and decisions. A rejection ends this run.

| Step | Signer | What to inspect |
| --- | --- | --- |
| `smoke_review` | Independent reviewer | Smoke observation, active incident, grant, selected reads, contract hashes and budget |
| `campaign_admin` | Mock administrator | Scope, approved project codes and explicit company-feed selection |
| `campaign_issuer` | Deployment issuer | Prior decisions and the exact request limits |
| `result_review` | Independent reviewer | After execution, review the reserved attempt, observed hashes, scope gaps and pagination |

After the issuer signs, call `execute_campaign(run)` once. Each read has one page and zero retries. A persistent reservation prevents another worker from repeating the batch, including after a crash. The service rechecks authorization before each request, inside the mock handler and before committing results. Any failure stops the batch without publishing partial results. An organization mismatch also records a new shared suspension. A fresh run and new decisions are required to retry.

After the final review, `assess_campaign(run)` validates the stored signatures, current contracts, revocation state and both rehearsal incident records. It returns aggregate counts only. Missing evidence or an expired grant blocks assessment. The CLI revokes the grant and verifies that the same records then fail assessment. It prints the pre-revocation verdict and discards its temporary database.

### Interpreting the campaign

The expected result is `offline_campaign=passed`, `documented_reads_covered=54`, `phase3b_ready=false` and `activation_eligible=false`. Exit 0 reports a successful rehearsal, 1 a blocked rehearsal and 2 invalid CLI arguments. Ten follow-up samples stop at the one-page limit. Two synthetic samples confirm a single organization. These observations do not establish real branch isolation or authorize a live request.

## Work still blocked

The [tenant administrator](org-isolation-and-suspension.md) must resolve the unexpected branch on `v2_order_list`, verify an isolated synthetic account and document the approved company, branch, projects and operations. Both company-wide order feeds remain blocked for live verification.

A future [deployment review](live-verification-architecture.md) must cover the real incident decision, protected credentials, shared revocation, sandbox-only authorization, live evidence controls and a separately reviewed read transport. This module cannot accept those credentials or turn a simulated decision into live access. Writes, destructive operations and runtime activation remain disabled.
