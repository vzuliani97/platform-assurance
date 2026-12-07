"""Command line: assure {security,resources,recovery}.

Read-only by default. Exit code 0 when no control FAILs, 1 when one does, 2 on
usage errors. Reports go to stdout (JSON) and optionally to an HTML file.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from . import recovery, resources, security
from .model import FAIL


def _tag_pair(value: str) -> tuple[str, str]:
    key, sep, val = value.partition("=")
    if not sep or not key:
        raise argparse.ArgumentTypeError(f"tag filter must be Key=Value, got {value!r}")
    return key, val


_ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")


def redact(text: str) -> str:
    """Hide AWS account IDs (bucket names and ARNs carry them) before a report is published."""
    return _ACCOUNT_ID.sub("<account-id>", text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="assure", description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)

    sec = sub.add_parser("security", help="read-only posture checks")
    sec.add_argument("--region", required=True)
    sec.add_argument(
        "--tag", action="append", default=[], type=_tag_pair, help="Key=Value filter for S3 and security groups"
    )
    sec.add_argument("--show-users", action="store_true", help="list IAM user names instead of counts")
    sec.add_argument(
        "--require-kms", action="store_true", help="treat S3 default encryption other than SSE-KMS as drift (FAIL)"
    )

    res = sub.add_parser("resources", help="unattached, idle and expired resources with cost estimates")
    res.add_argument("--region", required=True)
    res.add_argument("--delete-volume", help="delete ONE unattached sandbox volume by exact ID")
    res.add_argument("--confirm", action="store_true", help="actually delete (default is a dry run)")

    rec = sub.add_parser("recovery", help="backup, verified restore and invariants for PostgreSQL")
    rec.add_argument("--source-dsn", required=True)
    rec.add_argument("--restore-dsn", required=True)
    rec.add_argument("--workdir", default="backups")
    rec.add_argument("--bucket", help="round-trip the backup through this S3 bucket (SSE-KMS)")
    rec.add_argument("--kms-key")
    rec.add_argument("--region")
    rec.add_argument("--prefix", default="backups/", help="S3 key prefix for the backup and its manifest")
    rec.add_argument("--tamper", action="store_true", help="corrupt the copy to prove the restore refuses it")

    for p in (sec, res, rec):
        p.add_argument("--html", type=Path, help="also write an HTML report here")
        p.add_argument(
            "--redact", action="store_true", help="replace 12-digit AWS account IDs in the output with <account-id>"
        )

    args = ap.parse_args(argv)

    if args.command == "security":
        import boto3

        report = security.run(boto3.Session(), args.region, dict(args.tag), args.show_users, args.require_kms)
    elif args.command == "resources":
        import boto3

        if args.delete_volume:
            msg = resources.delete_volume(boto3.Session(), args.region, args.delete_volume, args.confirm)
            print(redact(msg) if args.redact else msg)
            return 0
        report = resources.run(boto3.Session(), args.region)
    else:
        s3 = None
        if args.bucket:
            import boto3

            s3 = boto3.Session().client("s3", region_name=args.region)
        report = recovery.run(
            args.source_dsn,
            args.restore_dsn,
            Path(args.workdir),
            s3,
            args.bucket,
            args.kms_key,
            args.tamper,
            args.prefix,
        )

    out_json, out_html = report.to_json(), report.to_html()
    if args.redact:
        out_json, out_html = redact(out_json), redact(out_html)
    print(out_json)
    if args.html:
        args.html.write_text(out_html)
    return 1 if report.summary()[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
