# Phase 3B offline preflight

**Live verification remains suspended under `ORG-INC-FD98750B16B3`.** This rehearsal tests whether a proposed first read stays within its signed limits. It uses synthetic data, disposable keys and an isolated temporary database. It neither reads nor clears the operator's local incident file.

```bash
uv run python -m smartup.phase3b
```

The command takes no options for credentials, a target URL, a real administrator decision or live execution. Exit 0 means the mock exercise passed. Exit 1 signals a blocked rehearsal. Unknown arguments exit 2. For the separate operational hold check, `uv run python -m smartup.readiness --require-phase3b` continues to exit 2.

## What runs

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

## Work still blocked

The [tenant administrator](org-isolation-and-suspension.md) must resolve the unexpected branch on `v2_order_list`, verify an isolated synthetic account and document the approved company, branch, projects and operations. Both company-wide order feeds remain outside this exercise.

A future [deployment review](live-verification-architecture.md) must cover the real incident decision, protected credentials, shared revocation, sandbox-only authorization, live evidence controls and a separately reviewed read transport. This module cannot accept those credentials or turn a simulated decision into live access. Writes, destructive operations and runtime activation remain disabled.
