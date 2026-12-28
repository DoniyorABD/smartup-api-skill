"""Restricted, encrypted SQLite state for Phase 3A workers on a shared local volume."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from smartup.read_verifier import OrgScopeSuspensionError
from smartup.security import SecurityError

OPEN_INCIDENT = "ORG-INC-FD98750B16B3"


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class VerificationStore:
    """One private database per deployment. Only explicit provisioning may create it."""

    def __init__(self, directory: Path, *, encryption_key: bytes, provision: bool = False):
        self._cipher = Fernet(encryption_key)
        if directory.is_symlink():
            raise SecurityError("Refusing a symlinked verification directory")
        directory = directory.resolve()
        if any(
            (parent / ".git").is_file() or (parent / ".git" / "HEAD").exists()
            for parent in (directory, *directory.parents)
        ):
            raise SecurityError("Private verification state must be outside Git")
        self._path = directory / "verification.sqlite"
        if provision:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check_path(directory, directory=True)
        if provision:
            # O_EXCL prevents accidental reinitialization or replacement of an incident.
            fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            with self.transaction() as conn:
                conn.execute(
                    "CREATE TABLE records (kind TEXT, ref TEXT, sealed BLOB NOT NULL, "
                    "PRIMARY KEY(kind, ref))"
                )
                self._suspend(conn, OPEN_INCIDENT, "v2_order_list")
        self.load_incident()

    @staticmethod
    def _check_path(path: Path, *, directory: bool = False) -> None:
        try:
            info = path.lstat()
        except OSError:
            raise SecurityError("Private verification state unavailable") from None
        if directory:
            valid = stat.S_ISDIR(info.st_mode)
        else:
            valid = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        if not valid or (
            os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077)
        ):
            raise SecurityError("Verification state must be private and owner-controlled")

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        self._check_path(self._path.parent, directory=True)
        self._check_path(self._path)
        try:
            conn = sqlite3.connect(self._path.as_uri() + "?mode=rw", uri=True, timeout=10)
            try:
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    yield conn
            finally:
                conn.close()
        except sqlite3.Error:
            raise SecurityError("Private verification storage unavailable or corrupt") from None

    def put(self, conn: sqlite3.Connection, kind: str, ref: str, value: dict[str, Any]) -> None:
        # Include the storage address inside the authenticated envelope.
        sealed = self._cipher.encrypt(canonical([1, kind, ref, value]))
        conn.execute("INSERT INTO records VALUES (?, ?, ?)", (kind, ref, sealed))

    def get(self, conn: sqlite3.Connection, kind: str, ref: str) -> dict[str, Any]:
        row = conn.execute(
            "SELECT sealed FROM records WHERE kind = ? AND ref = ?", (kind, ref)
        ).fetchone()
        if not row or not isinstance(row[0], bytes):
            raise SecurityError("Missing private verification record")
        try:
            version, saved_kind, saved_ref, data = json.loads(self._cipher.decrypt(row[0]))
        except (InvalidToken, ValueError, TypeError):
            raise SecurityError("Invalid private verification record") from None
        if (version, saved_kind, saved_ref) != (1, kind, ref) or not isinstance(data, dict):
            raise SecurityError("Private verification record binding mismatch")
        return data

    def _suspend(self, conn: sqlite3.Connection, incident_id: str, op_id: str) -> dict[str, Any]:
        marker = {
            "suspended": True,
            "incident_id": incident_id,
            "operation_id": op_id,
            "recorded_at": int(time.time()),
        }
        self.put(conn, "incident", incident_id, marker)
        conn.execute("DELETE FROM records WHERE kind = 'current' AND ref = 'incident'")
        self.put(conn, "current", "incident", {"id": incident_id})
        return marker

    def current(self, conn: sqlite3.Connection) -> dict[str, Any]:
        ref = self.get(conn, "current", "incident").get("id")
        if not isinstance(ref, str) or not ref:
            raise SecurityError("Invalid shared incident pointer")
        marker = self.get(conn, "incident", ref)
        if marker.get("incident_id") != ref or marker.get("suspended") is not True:
            raise SecurityError("Invalid shared incident state")
        return marker

    def load_incident(self) -> dict[str, Any]:
        with self.transaction() as conn:
            return self.current(conn)

    def assert_not_suspended(self) -> None:
        try:
            self.load_incident()
        except SecurityError as exc:
            raise OrgScopeSuspensionError("Shared incident state unavailable") from exc
        raise OrgScopeSuspensionError("Shared verification suspended during Phase 3A")

    def record_incident(self, incident: dict[str, Any]) -> dict[str, Any]:
        from smartup.read_verifier import BOUNDED_PROBE_REGISTRY

        op_id = incident.get("operation_id")
        if not isinstance(op_id, str) or op_id not in BOUNDED_PROBE_REGISTRY:
            op_id = "unknown"
        with self.transaction() as conn:
            self.current(conn)
            return self._suspend(conn, f"ORG-INC-{uuid.uuid4().hex.upper()}", op_id)

    def clear_incident(self, cleared: dict[str, Any]) -> dict[str, Any]:
        raise OrgScopeSuspensionError("Phase 3A cannot clear a shared incident")
