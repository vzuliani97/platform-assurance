"""`assure recovery`: back up a PostgreSQL database, restore it elsewhere, prove it.

Steps and evidence:
  1. Record the source checkpoint (latest committed invoice) and table counts.
  2. pg_dump (custom format) and write a manifest with the SHA-256 of the dump.
  3. Optionally upload dump and manifest to S3 with SSE-KMS, and download them back.
  4. Verify the dump against the trusted manifest. A mismatch stops the restore.
  5. Restore into a different database (never the source) and validate row counts,
     foreign-key integrity and the invoice-total invariant.

RTO is measured from the start of step 3/4 (recovery begins) to the end of step 5.
Data loss (RPO) is the gap between the source checkpoint and the newest invoice in
the restored copy. A local PostgreSQL restore is not an RDS restore.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import subprocess  # noqa: S404 (fixed argument lists, no shell)
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .model import FAIL, PASS, Report, Result

TABLES = ("customers", "invoices", "invoice_lines")


def _psql(dsn: str, sql: str) -> str:
    out = subprocess.run(  # noqa: S603, S607 (psql from PATH, fixed arguments)
        ["psql", dsn, "-v", "ON_ERROR_STOP=1", "-At", "-c", sql],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    )
    return out.stdout.strip()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _same_database(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.hostname, pa.port, pa.path) == (pb.hostname, pb.port, pb.path)


def snapshot(dsn: str) -> dict[str, Any]:
    counts = {t: int(_psql(dsn, f"SELECT count(*) FROM {t}")) for t in TABLES}  # noqa: S608 (fixed names)
    latest = _psql(dsn, "SELECT coalesce(max(created_at)::text, '') FROM invoices")
    return {"counts": counts, "latest_invoice_at": latest}


def backup(source_dsn: str, workdir: Path) -> tuple[Path, dict[str, Any]]:
    workdir.mkdir(parents=True, exist_ok=True)
    backup_id = f"bk-{dt.datetime.now(dt.UTC):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}"
    checkpoint = snapshot(source_dsn)
    dump = workdir / f"{backup_id}.dump"
    subprocess.run(["pg_dump", "-Fc", "--no-owner", "-f", str(dump), source_dsn], check=True)  # noqa: S603,S607
    manifest = {
        "backup_id": backup_id,
        "created_utc": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "format": "pg_dump custom",
        "sha256": _sha256(dump),
        "size_bytes": dump.stat().st_size,
        "source_checkpoint": checkpoint,
    }
    (workdir / f"{backup_id}.manifest.json").write_text(json.dumps(manifest, indent=2))
    return dump, manifest


def upload_and_fetch(
    s3: Any, bucket: str, kms_key: str | None, dump: Path, manifest: dict[str, Any], prefix: str = "backups/"
) -> Path:
    """Round-trip through S3 so the restore uses the stored copy, not the local file."""
    key = f"{prefix}{manifest['backup_id']}"
    extra = {"ServerSideEncryption": "aws:kms", **({"SSEKMSKeyId": kms_key} if kms_key else {})}
    s3.upload_file(str(dump), bucket, f"{key}.dump", ExtraArgs=extra)
    s3.put_object(Bucket=bucket, Key=f"{key}.manifest.json", Body=json.dumps(manifest).encode(), **extra)
    fetched = dump.with_suffix(".fetched.dump")
    s3.download_file(bucket, f"{key}.dump", str(fetched))
    return fetched


def restore_and_validate(
    dump: Path, manifest: dict[str, Any], restore_dsn: str, source_dsn: str, started: float
) -> Report:
    report = Report("assure recovery", {"backup_id": manifest["backup_id"]})
    if _same_database(restore_dsn, source_dsn):
        raise ValueError("restore target is the source database; refusing to overwrite it")

    actual = _sha256(dump)
    if actual != manifest["sha256"]:
        report.add(
            Result(
                "RECOVERY-INTEGRITY", dump.name, FAIL, "checksum does not match the trusted manifest; restore skipped"
            )
        )
        return report
    report.add(Result("RECOVERY-INTEGRITY", dump.name, PASS, "checksum matches the trusted manifest"))

    subprocess.run(  # noqa: S603, S607 (pg_restore from PATH, fixed arguments)
        ["pg_restore", "--clean", "--if-exists", "--no-owner", "--exit-on-error", "-d", restore_dsn, str(dump)],  # noqa: S607
        check=True,
        capture_output=True,
    )
    restored = snapshot(restore_dsn)
    expected = manifest["source_checkpoint"]

    for table in TABLES:
        want, got = expected["counts"][table], restored["counts"][table]
        report.add(
            Result("RECOVERY-ROWS", table, PASS if want == got else FAIL, f"{got} rows restored, {want} at checkpoint")
        )
    orphans = int(
        _psql(
            restore_dsn,
            "SELECT (SELECT count(*) FROM invoices i LEFT JOIN customers c ON c.id = i.customer_id WHERE c.id IS NULL)"
            " + (SELECT count(*) FROM invoice_lines l LEFT JOIN invoices i ON i.id = l.invoice_id WHERE i.id IS NULL)",
        )
    )
    report.add(Result("RECOVERY-FK", "restore", PASS if orphans == 0 else FAIL, f"{orphans} orphan row(s)"))
    bad_totals = int(
        _psql(
            restore_dsn,
            "SELECT count(*) FROM invoices i JOIN (SELECT invoice_id, sum(line_total_minor) s FROM invoice_lines"
            " GROUP BY invoice_id) l ON l.invoice_id = i.id WHERE i.total_minor <> l.s",
        )
    )
    report.add(
        Result(
            "RECOVERY-INVARIANT",
            "invoices",
            PASS if bad_totals == 0 else FAIL,
            f"{bad_totals} invoice(s) whose total differs from the sum of its lines",
        )
    )
    rto = round(time.monotonic() - started, 2)
    gap = None
    if expected["latest_invoice_at"] and restored["latest_invoice_at"]:
        src = dt.datetime.fromisoformat(expected["latest_invoice_at"])
        dst = dt.datetime.fromisoformat(restored["latest_invoice_at"])
        gap = (src - dst).total_seconds()
    report.scope.update({"rto_seconds": rto, "data_loss_seconds_vs_checkpoint": gap})
    return report


def run(
    source_dsn: str,
    restore_dsn: str,
    workdir: Path,
    s3: Any = None,
    bucket: str | None = None,
    kms_key: str | None = None,
    tamper: bool = False,
    prefix: str = "backups/",
) -> Report:
    dump, manifest = backup(source_dsn, workdir)
    started = time.monotonic()  # recovery starts when we go back to the stored copy
    if s3 is not None and bucket:
        dump = upload_and_fetch(s3, bucket, kms_key, dump, manifest, prefix)
    if tamper:  # game-day switch: corrupt the copy to prove the restore refuses it
        with dump.open("ab") as fh:
            fh.write(b"\0corrupted")
    return restore_and_validate(dump, manifest, restore_dsn, source_dsn, started)
