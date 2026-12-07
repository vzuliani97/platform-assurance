"""Command line: assure {security,resources,recovery}.

Read-only by default. Exit code 0 when no control FAILs, 1 when one does, 2 on
usage errors. Reports go to stdout (JSON) and optionally to an HTML file.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import recovery, resources, security
from .model import FAIL


def _tag_pair(value: str) -> tuple[str, str]:
    key, sep, val = value.partition("=")
    if not sep or not key:
        raise argparse.ArgumentTypeError(f"tag filter must be Key=Value, got {value!r}")
    return key, val


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="assure", description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)

    sec = sub.add_parser("security", help="read-only posture checks")
    sec.add_argument("--region", required=True)
    sec.add_argument(
        "--tag", action="append", default=[], type=_tag_pair, help="Key=Value filter for S3 and security groups"
    )
    sec.add_argument("--show-users", action="store_true", help="list IAM user names instead of counts")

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
    rec.add_argument("--tamper", action="store_true", help="corrupt the copy to prove the restore refuses it")

    for p in (sec, res, rec):
        p.add_argument("--html", type=Path, help="also write an HTML report here")

    args = ap.parse_args(argv)

    if args.command == "security":
        import boto3

        report = security.run(boto3.Session(), args.region, dict(args.tag), args.show_users)
    elif args.command == "resources":
        import boto3

        if args.delete_volume:
            print(resources.delete_volume(boto3.Session(), args.region, args.delete_volume, args.confirm))
            return 0
        report = resources.run(boto3.Session(), args.region)
    else:
        s3 = None
        if args.bucket:
            import boto3

            s3 = boto3.Session().client("s3", region_name=args.region)
        report = recovery.run(
            args.source_dsn, args.restore_dsn, Path(args.workdir), s3, args.bucket, args.kms_key, args.tamper
        )

    print(report.to_json())
    if args.html:
        args.html.write_text(report.to_html())
    return 1 if report.summary()[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
