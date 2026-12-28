"""Deployment-side authority for synthetic verification. No SmartUp credentials or live grants."""

from __future__ import annotations

import hashlib
import sqlite3
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from smartup.offline_verification import run_offline_verification
from smartup.sdk.config import MOCK_BASE_URL
from smartup.sdk.generated_contracts import OPERATION_CONTRACT_INDEX
from smartup.security import SecurityError
from smartup.verification_store import VerificationStore, canonical


class GrantRevokedError(SecurityError):
    """A trusted issuer revoked this grant in shared storage."""


@dataclass(frozen=True)
class OfflineGrant:
    """Short-lived capability for a synthetic run. Never accepted as live clearance."""

    grant_id: str
    signature: bytes = field(repr=False)


def _verify(key: Ed25519PublicKey, signature: bytes, claims: dict[str, Any]) -> None:
    try:
        key.verify(signature, canonical(claims))
    except InvalidSignature:
        raise SecurityError("Untrusted verification signature") from None


def _digest(report: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(report)).hexdigest()


class OfflineDeployment:
    """Bootstrap once in the trusted host. Inject identities and keys independently of jobs."""

    def __init__(
        self,
        store: VerificationStore,
        *,
        deployment_id: str,
        tenant_id: str,
        filial_id: str,
        issuer: Ed25519PublicKey,
        operators: frozenset[str],
        reviewers: Mapping[str, Ed25519PublicKey],
    ) -> None:
        identities = (deployment_id, tenant_id, filial_id, *operators, *reviewers)
        if any(not name or name != name.strip() for name in identities):
            raise SecurityError("Explicit deployment, tenant, branch and identities required")
        keys = [k.public_bytes_raw() for k in (issuer, *reviewers.values())]
        if (
            not operators
            or not reviewers
            or operators & reviewers.keys()
            or len(set(keys)) != len(keys)
        ):
            raise SecurityError("Separate issuer, operator and reviewer roles required")
        self._store = store
        self._issuer = issuer
        self._operators = frozenset(operators)
        self._reviewers = dict(reviewers)
        projects = {
            r["project_code"] for r in OPERATION_CONTRACT_INDEX.values() if r["risk"] == "read"
        }
        self._scope = {
            "purpose": "phase3a.synthetic-read.v1",
            "deployment": deployment_id,
            "environment": "offline-mock",
            "origin": MOCK_BASE_URL,
            "tenant": tenant_id,
            "filial": filial_id,
            "projects": sorted(projects),
        }

    def issue(
        self, operator: str, signer: Ed25519PrivateKey, *, ttl_seconds: int = 900
    ) -> OfflineGrant:
        if (
            operator not in self._operators
            or type(ttl_seconds) is not int
            or not 1 <= ttl_seconds <= 3600
        ):
            raise SecurityError("Invalid offline operator or grant lifetime")
        with self._store.transaction() as conn:
            now = int(time.time())
            grant_id = uuid.uuid4().hex
            claims = {
                "id": grant_id,
                "scope": self._scope,
                "operator": operator,
                "issued": now,
                "expires": now + ttl_seconds,
                "incident": self._store.current(conn)["incident_id"],
            }
            signature = signer.sign(canonical(claims))
            _verify(self._issuer, signature, claims)
            self._store.put(
                conn,
                "grant",
                grant_id,
                {
                    "claims": claims,
                    "signature": signature.hex(),
                    "revoked": False,
                },
            )
            return OfflineGrant(grant_id, signature)

    def revoke(self, grant_id: str, signer: Ed25519PrivateKey) -> None:
        with self._store.transaction() as conn:
            record = self._store.get(conn, "grant", grant_id)
            claims = record["claims"]
            if claims["scope"] != self._scope:
                raise SecurityError("Grant scope mismatch")
            _verify(self._issuer, bytes.fromhex(record["signature"]), claims)
            revoke = {"purpose": "phase3a.revoke.v1", "id": grant_id, "scope": self._scope}
            _verify(self._issuer, signer.sign(canonical(revoke)), revoke)
            if record["revoked"] is False:
                record.update(revoked=True, revoked_at=int(time.time()))
                conn.execute("DELETE FROM records WHERE kind='grant' AND ref=?", (grant_id,))
                self._store.put(conn, "grant", grant_id, record)

    def _check_grant(
        self,
        conn: sqlite3.Connection,
        grant_id: str,
        signature: bytes | None = None,
    ) -> None:
        record = self._store.get(conn, "grant", grant_id)
        claims = record["claims"]
        _verify(self._issuer, bytes.fromhex(record["signature"]), claims)
        if signature is not None:
            _verify(self._issuer, signature, claims)
        if (
            claims["id"] != grant_id
            or claims["scope"] != self._scope
            or claims["operator"] not in self._operators
        ):
            raise SecurityError("Grant scope mismatch")
        if record["revoked"] is not False:
            raise GrantRevokedError("Offline grant revoked")
        if not claims["issued"] <= int(time.time()) < claims["expires"]:
            raise SecurityError("Offline grant expired or not yet valid")
        if claims["incident"] != self._store.current(conn)["incident_id"]:
            raise SecurityError("Shared incident changed since authorization")

    def _replay(self) -> dict[str, Any]:
        report = run_offline_verification()
        for row in report["records"]:
            if row.get("reason") == "organization_mismatch":
                self._store.record_incident({"operation_id": row["operation_id"]})
                raise SecurityError("Organization mismatch during offline replay")
        return report

    def capture(self, grant: OfflineGrant) -> str:
        """Collect evidence internally. No API accepts a caller's report or raw capture."""
        if not isinstance(grant, OfflineGrant) or not isinstance(grant.signature, bytes):
            raise SecurityError("Signed offline grant required")
        with self._store.transaction() as conn:
            self._check_grant(conn, grant.grant_id, grant.signature)
        report = self._replay()
        # A second worker can revoke a grant or record a new incident during replay.
        with self._store.transaction() as conn:
            self._check_grant(conn, grant.grant_id, grant.signature)
            run_id = uuid.uuid4().hex
            self._store.put(
                conn,
                "run",
                run_id,
                {
                    "grant": grant.grant_id,
                    "captured": int(time.time()),
                    "report": report,
                    "digest": _digest(report),
                },
            )
        return run_id

    def _run(self, conn: sqlite3.Connection, run_id: str) -> dict[str, Any]:
        run = self._store.get(conn, "run", run_id)
        self._check_grant(conn, run["grant"])
        if run["digest"] != _digest(run["report"]):
            raise SecurityError("Private evidence digest mismatch")
        return run

    def inspect(self, run_id: str) -> dict[str, Any]:
        """Return the exact snapshot and digest for independent, private inspection."""
        with self._store.transaction() as conn:
            return self._run(conn, run_id)

    def _reviewer(self, identity: str) -> Ed25519PublicKey:
        if identity not in self._reviewers:
            raise SecurityError("Unknown reviewer")
        return self._reviewers[identity]

    def review(
        self,
        run_id: str,
        *,
        expected_digest: str,
        reviewer: str,
        signer: Ed25519PrivateKey,
        approve: bool,
    ) -> None:
        """Record one immutable, signed decision for a specific inspected snapshot."""
        key = self._reviewer(reviewer)
        with self._store.transaction() as conn:
            run = self._run(conn, run_id)
            report = run["report"]
            if type(approve) is not bool or expected_digest != run["digest"]:
                raise SecurityError("Explicit review decision and matching digest required")
            if approve and (
                report["status"] != "passed"
                or report["activation_eligible"] is not False
                or report["evidence_classification"] != "mock_observation"
            ):
                raise SecurityError("Only passing offline evidence may be approved")
            decision = {
                "purpose": "phase3a.review.v1",
                "scope": self._scope,
                "run": run_id,
                "grant": run["grant"],
                "digest": run["digest"],
                "reviewer": reviewer,
                "approved": approve,
                "reviewed": int(time.time()),
            }
            signature = signer.sign(canonical(decision))
            _verify(key, signature, decision)
            self._store.put(
                conn,
                "decision",
                run_id,
                {
                    "claims": decision,
                    "signature": signature.hex(),
                },
            )

    def _approved_run(self, conn: sqlite3.Connection, run_id: str) -> dict[str, Any]:
        """Check the review and grant within the caller's transaction."""
        run = self._run(conn, run_id)
        signed = self._store.get(conn, "decision", run_id)
        claims = signed["claims"]
        _verify(self._reviewer(claims["reviewer"]), bytes.fromhex(signed["signature"]), claims)
        if (
            claims["purpose"] != "phase3a.review.v1"
            or claims["scope"] != self._scope
            or claims["run"] != run_id
            or claims["grant"] != run["grant"]
            or claims["digest"] != run["digest"]
            or claims["approved"] is not True
        ):
            raise SecurityError("Missing matching offline approval")
        return run

    def _approved_digest(self, run_id: str) -> str:
        with self._store.transaction() as conn:
            run = self._approved_run(conn, run_id)
            return str(run["digest"])

    def verify_review(self, run_id: str) -> dict[str, Any]:
        """Recheck current contracts and signed review before reporting readiness."""
        digest = self._approved_digest(run_id)
        current = self._replay()
        if (
            current["status"] != "passed"
            or _digest(current) != digest
            or self._approved_digest(run_id) != digest
        ):
            raise SecurityError("Offline evidence stale or failed")
        return current
