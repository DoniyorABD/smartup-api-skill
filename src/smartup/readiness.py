"""Offline Phase 3A assessment. A passing rehearsal can never enable Phase 3B."""

from __future__ import annotations

import argparse
import json
import tempfile
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from smartup.deployment import GrantRevokedError, OfflineDeployment
from smartup.security import SecurityError
from smartup.verification_store import OPEN_INCIDENT, VerificationStore


def live_hold() -> dict[str, Any]:
    """Every offline rehearsal preserves the same unconditional live hold."""
    return {
        "phase3b_ready": False,
        "activation_eligible": False,
        "evidence_classification": "mock_observation",
        "phase3b_blockers": [
            OPEN_INCIDENT,
            "tenant_administrator_isolation_clearance_required",
            "deployment_sandbox_authorization_required",
            "live_transport_disabled",
        ],
    }


def assess(deployment: OfflineDeployment, run_id: str) -> dict[str, Any]:
    """Compute a public verdict from verified private records without exposing their contents."""
    result = {"phase3a": "blocked", **live_hold()}
    try:
        report = deployment.verify_review(run_id)
    except SecurityError:
        return {**result, "reason": "current_reviewed_evidence_required"}
    records = report["records"]
    return {
        **result,
        "phase3a": "passed",
        "contracts": report["summary"],
        "scope": dict(Counter(r["org_scope_confidence"] for r in records)),
        "pagination": dict(Counter(r["pagination"] for r in records)),
    }


def rehearse() -> dict[str, Any]:
    """Exercise the whole workflow in an isolated, disposable deployment."""
    issuer = Ed25519PrivateKey.generate()
    reviewer = Ed25519PrivateKey.generate()
    encryption_key = Fernet.generate_key()

    def worker(root: Path, *, provision: bool = False) -> OfflineDeployment:
        return OfflineDeployment(
            VerificationStore(root, encryption_key=encryption_key, provision=provision),
            deployment_id="SYNTHETIC",
            tenant_id="SYN-VERIFY",
            filial_id="101",
            issuer=issuer.public_key(),
            operators=frozenset({"operator"}),
            reviewers={"reviewer": reviewer.public_key()},
        )

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        first = worker(root, provision=True)
        grant = first.issue("operator", issuer)
        run_id = first.capture(grant)
        second = worker(root)
        snapshot = second.inspect(run_id)
        passed = snapshot["report"]["status"] == "passed"
        second.review(
            run_id,
            expected_digest=snapshot["digest"],
            reviewer="reviewer",
            signer=reviewer,
            approve=passed,
        )
        verdict = assess(second, run_id)
        first.revoke(grant.grant_id, issuer)
        try:
            second.inspect(run_id)
        except GrantRevokedError:
            return {**verdict, "execution": "disposable_rehearsal"}
        raise SecurityError("Revocation check failed")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--require-phase3b",
        action="store_true",
        help="Exit 2 when operational clearance is still missing",
    )
    args = parser.parse_args(argv)
    try:
        verdict = rehearse()
    except (SecurityError, OSError):
        print(
            json.dumps(
                {
                    "phase3a": "blocked",
                    "phase3b_ready": False,
                    "reason": "offline_controls_unavailable",
                }
            )
        )
        return 1
    print(json.dumps(verdict, indent=2, sort_keys=True))
    if verdict["phase3a"] != "passed":
        return 1
    return 2 if args.require_phase3b and not verdict["phase3b_ready"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
