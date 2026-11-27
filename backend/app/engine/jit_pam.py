from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.models import AuditLogEntry, CloudProvider, JITAccessRequestInput, JITLease


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _parse_iso(val: str) -> datetime:
    return datetime.fromisoformat(val.replace("Z", "+00:00"))


class JITPAMManager:
    """Manages Conditional Access checks, ephemeral JIT PAM leases, and tamper-evident audit logs."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_demo_data()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS jit_leases (
                lease_id TEXT PRIMARY KEY,
                requester TEXT NOT NULL,
                role_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                ticket_id TEXT NOT NULL,
                justification TEXT NOT NULL,
                status TEXT NOT NULL,
                conditional_access_checks TEXT NOT NULL,
                denial_reason TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                revoked_at TEXT,
                ephemeral_token_preview TEXT,
                duration_minutes INTEGER NOT NULL DEFAULT 15
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                outcome TEXT NOT NULL,
                details TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def _append_audit(self, actor: str, action: str, target: str, outcome: str, details: dict) -> AuditLogEntry:
        cur = self._conn.cursor()
        row = cur.execute("SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row["entry_hash"] if row else "0" * 64
        ts = _iso(_utc_now())
        payload = json.dumps(
            {
                "timestamp": ts,
                "actor": actor,
                "action": action,
                "target": target,
                "outcome": outcome,
                "details": details,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
        )
        entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        cur.execute(
            """
            INSERT INTO audit_logs (timestamp, actor, action, target, outcome, details, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, actor, action, target, outcome, json.dumps(details, sort_keys=True), prev_hash, entry_hash),
        )
        seq = cur.lastrowid
        self._conn.commit()
        return AuditLogEntry(
            seq=seq or 1,
            timestamp=ts,
            actor=actor,
            action=action,
            target=target,
            outcome=outcome,
            details=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def _seed_demo_data(self) -> None:
        cur = self._conn.cursor()
        count = cur.execute("SELECT COUNT(*) FROM jit_leases").fetchone()[0]
        if count > 0:
            return
        now = _utc_now()
        # Seed one pending request and one completed/revoked request for instant demo context
        self._insert_lease_row(
            lease_id="JIT-1041",
            requester="priya.sre@corp-health.org",
            role_id="AWS-CloudOps-BreakGlass-Role",
            provider=CloudProvider.AWS.value,
            ticket_id="INC-4821",
            justification="Inspect KMS rotation failure on clinical staging cluster",
            status="PENDING",
            checks={"mfa_verified": True, "device_compliant": True, "source_ip_trusted": True},
            denial_reason=None,
            created_at=_iso(now - timedelta(minutes=4)),
            expires_at=None,
            revoked_at=None,
            token_preview=None,
            duration_minutes=15,
        )
        self._append_audit(
            "priya.sre@corp-health.org",
            "JIT_ACCESS_REQUESTED",
            "AWS-CloudOps-BreakGlass-Role",
            "PENDING_APPROVAL",
            {"lease_id": "JIT-1041", "ticket_id": "INC-4821"},
        )

        self._insert_lease_row(
            lease_id="JIT-1039",
            requester="rohan.sapbasis@enterprise.com",
            role_id="SAP-PaPM-Tenant-Admin",
            provider=CloudProvider.SAP_CLOUD.value,
            ticket_id="CHG-9920",
            justification="Apply Minimum Security Baseline transport & HANA CMK binding",
            status="REVOKED",
            checks={"mfa_verified": True, "device_compliant": True, "source_ip_trusted": True},
            denial_reason=None,
            created_at=_iso(now - timedelta(minutes=45)),
            expires_at=_iso(now - timedelta(minutes=15)),
            revoked_at=_iso(now - timedelta(minutes=15)),
            token_preview="entra-pim-8f2a...c91e",
            duration_minutes=30,
        )
        self._append_audit(
            "stratum-ttl-reaper",
            "JIT_LEASE_AUTO_REVOKED",
            "SAP-PaPM-Tenant-Admin",
            "REVOKED",
            {"lease_id": "JIT-1039", "reason": "TTL expired (30m)"},
        )

    def _insert_lease_row(
        self,
        lease_id: str,
        requester: str,
        role_id: str,
        provider: str,
        ticket_id: str,
        justification: str,
        status: str,
        checks: dict[str, bool],
        denial_reason: str | None,
        created_at: str,
        expires_at: str | None,
        revoked_at: str | None,
        token_preview: str | None,
        duration_minutes: int,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO jit_leases (
                lease_id, requester, role_id, provider, ticket_id, justification,
                status, conditional_access_checks, denial_reason, created_at,
                expires_at, revoked_at, ephemeral_token_preview, duration_minutes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                lease_id,
                requester,
                role_id,
                provider,
                ticket_id,
                justification,
                status,
                json.dumps(checks),
                denial_reason,
                created_at,
                expires_at,
                revoked_at,
                token_preview,
                duration_minutes,
            ),
        )
        self._conn.commit()

    def _row_to_lease(self, row: sqlite3.Row) -> JITLease:
        return JITLease(
            lease_id=row["lease_id"],
            requester=row["requester"],
            role_id=row["role_id"],
            provider=CloudProvider(row["provider"]),
            ticket_id=row["ticket_id"],
            justification=row["justification"],
            status=row["status"],
            conditional_access_checks=json.loads(row["conditional_access_checks"]),
            denial_reason=row["denial_reason"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            revoked_at=row["revoked_at"],
            ephemeral_token_preview=row["ephemeral_token_preview"],
        )

    def expire_due_leases(self) -> int:
        now = _utc_now()
        cur = self._conn.cursor()
        rows = cur.execute("SELECT * FROM jit_leases WHERE status = 'ACTIVE' AND expires_at IS NOT NULL").fetchall()
        expired_count = 0
        for row in rows:
            if _parse_iso(row["expires_at"]) <= now:
                ts = _iso(now)
                cur.execute(
                    "UPDATE jit_leases SET status = 'EXPIRED', revoked_at = ? WHERE lease_id = ?",
                    (ts, row["lease_id"]),
                )
                self._conn.commit()
                self._append_audit(
                    "stratum-ttl-reaper",
                    "JIT_LEASE_AUTO_REVOKED",
                    row["role_id"],
                    "EXPIRED",
                    {"lease_id": row["lease_id"], "requester": row["requester"]},
                )
                expired_count += 1
        return expired_count

    def request_access(self, req: JITAccessRequestInput) -> JITLease:
        self.expire_due_leases()
        lease_id = f"JIT-{secrets.randbelow(9000) + 1000}"
        now = _iso(_utc_now())
        checks = {
            "mfa_verified": req.mfa_verified,
            "device_compliant": req.device_compliant,
            "source_ip_trusted": req.source_ip_trusted,
        }
        failed = [k for k, ok in checks.items() if not ok]
        if failed:
            reason = f"Conditional Access policy blocked elevation: failed {', '.join(failed)}"
            self._insert_lease_row(
                lease_id=lease_id,
                requester=req.requester,
                role_id=req.role_id,
                provider=req.provider.value,
                ticket_id=req.ticket_id,
                justification=req.justification,
                status="DENIED",
                checks=checks,
                denial_reason=reason,
                created_at=now,
                expires_at=None,
                revoked_at=now,
                token_preview=None,
                duration_minutes=req.duration_minutes,
            )
            self._append_audit(
                req.requester,
                "JIT_ACCESS_BLOCKED_BY_CA",
                req.role_id,
                "DENIED",
                {"lease_id": lease_id, "failed_checks": failed},
            )
        else:
            self._insert_lease_row(
                lease_id=lease_id,
                requester=req.requester,
                role_id=req.role_id,
                provider=req.provider.value,
                ticket_id=req.ticket_id,
                justification=req.justification,
                status="PENDING",
                checks=checks,
                denial_reason=None,
                created_at=now,
                expires_at=None,
                revoked_at=None,
                token_preview=None,
                duration_minutes=req.duration_minutes,
            )
            self._append_audit(
                req.requester,
                "JIT_ACCESS_REQUESTED",
                req.role_id,
                "PENDING_APPROVAL",
                {"lease_id": lease_id, "ticket_id": req.ticket_id, "duration_minutes": req.duration_minutes},
            )
        row = self._conn.execute("SELECT * FROM jit_leases WHERE lease_id = ?", (lease_id,)).fetchone()
        return self._row_to_lease(row)

    def approve_lease(self, lease_id: str, approver: str = "secops-lead@enterprise.com", ttl_override_seconds: int | None = None) -> JITLease:
        self.expire_due_leases()
        row = self._conn.execute("SELECT * FROM jit_leases WHERE lease_id = ?", (lease_id,)).fetchone()
        if not row:
            raise KeyError(f"Lease {lease_id} not found")
        if row["status"] != "PENDING":
            raise ValueError(f"Lease {lease_id} cannot be approved from status {row['status']}")

        now = _utc_now()
        delta = timedelta(seconds=ttl_override_seconds) if ttl_override_seconds else timedelta(minutes=row["duration_minutes"])
        expires_at = _iso(now + delta)
        prefix = "ASIA" if row["provider"] == CloudProvider.AWS.value else "entra-pim"
        token_preview = f"{prefix}-{secrets.token_hex(3)}...{secrets.token_hex(2)}"

        self._conn.execute(
            "UPDATE jit_leases SET status = 'ACTIVE', expires_at = ?, ephemeral_token_preview = ? WHERE lease_id = ?",
            (expires_at, token_preview, lease_id),
        )
        self._conn.commit()
        self._append_audit(
            approver,
            "JIT_LEASE_APPROVED",
            row["role_id"],
            "ACTIVE",
            {"lease_id": lease_id, "requester": row["requester"], "expires_at": expires_at},
        )
        updated = self._conn.execute("SELECT * FROM jit_leases WHERE lease_id = ?", (lease_id,)).fetchone()
        return self._row_to_lease(updated)

    def revoke_lease(self, lease_id: str, actor: str = "secops-lead@enterprise.com") -> JITLease:
        row = self._conn.execute("SELECT * FROM jit_leases WHERE lease_id = ?", (lease_id,)).fetchone()
        if not row:
            raise KeyError(f"Lease {lease_id} not found")
        now = _iso(_utc_now())
        self._conn.execute(
            "UPDATE jit_leases SET status = 'REVOKED', revoked_at = ? WHERE lease_id = ?",
            (now, lease_id),
        )
        self._conn.commit()
        self._append_audit(
            actor,
            "JIT_LEASE_MANUALLY_REVOKED",
            row["role_id"],
            "REVOKED",
            {"lease_id": lease_id, "requester": row["requester"]},
        )
        updated = self._conn.execute("SELECT * FROM jit_leases WHERE lease_id = ?", (lease_id,)).fetchone()
        return self._row_to_lease(updated)

    def list_leases(self) -> list[JITLease]:
        self.expire_due_leases()
        rows = self._conn.execute("SELECT * FROM jit_leases ORDER BY created_at DESC").fetchall()
        return [self._row_to_lease(r) for r in rows]

    def list_audit_logs(self, limit: int = 50) -> list[AuditLogEntry]:
        rows = self._conn.execute("SELECT * FROM audit_logs ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [
            AuditLogEntry(
                seq=r["seq"],
                timestamp=r["timestamp"],
                actor=r["actor"],
                action=r["action"],
                target=r["target"],
                outcome=r["outcome"],
                details=json.loads(r["details"]),
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
            )
            for r in rows
        ]

    def verify_audit_chain(self) -> dict[str, object]:
        rows = self._conn.execute("SELECT * FROM audit_logs ORDER BY seq ASC").fetchall()
        expected_prev = "0" * 64
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return {"valid": False, "entries_checked": r["seq"], "broken_at_seq": r["seq"]}
            payload = json.dumps(
                {
                    "timestamp": r["timestamp"],
                    "actor": r["actor"],
                    "action": r["action"],
                    "target": r["target"],
                    "outcome": r["outcome"],
                    "details": json.loads(r["details"]),
                    "prev_hash": r["prev_hash"],
                },
                sort_keys=True,
            )
            recomputed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if recomputed != r["entry_hash"]:
                return {"valid": False, "entries_checked": r["seq"], "broken_at_seq": r["seq"]}
            expected_prev = r["entry_hash"]
        return {"valid": True, "entries_checked": len(rows), "broken_at_seq": None}
