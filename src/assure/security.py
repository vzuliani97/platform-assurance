"""`assure security`: a small, read-only posture check of one account and region.

It does not try to replace Prowler or Security Hub. It evaluates a handful of
controls the portfolio sandbox depends on, with explicit reasons, and treats any
API failure as UNKNOWN. Personal identities from the IAM credential report are
reduced to counts unless --show-users is passed.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import time
from typing import Any

from botocore.exceptions import ClientError

from .model import FAIL, NA, PASS, UNKNOWN, Report, Result

SAFE_PUBLIC_PORTS = {80, 443}
KEY_MAX_AGE_DAYS = 90


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "Unknown")


def _tags_match(tags: list[dict[str, str]], wanted: dict[str, str]) -> bool:
    have = {t["Key"]: t["Value"] for t in tags or []}
    return all(have.get(k) == v for k, v in wanted.items())


def s3_controls(s3: Any, tag_filter: dict[str, str], require_kms: bool = False) -> list[Result]:
    results: list[Result] = []
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as exc:
        return [Result("S3-INVENTORY", "account", UNKNOWN, f"ListBuckets failed: {_code(exc)}")]
    for b in buckets:
        name = b["Name"]
        if tag_filter:
            try:
                tags = s3.get_bucket_tagging(Bucket=name).get("TagSet", [])
            except ClientError:
                tags = []
            if not _tags_match(tags, tag_filter):
                continue
        # Block Public Access: all four settings must be on.
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            off = [k for k, v in cfg.items() if not v]
            results.append(
                Result(
                    "S3-BPA",
                    name,
                    FAIL if off else PASS,
                    f"disabled: {', '.join(off)}" if off else "all four settings on",
                )
            )
        except ClientError as exc:
            if _code(exc) == "NoSuchPublicAccessBlockConfiguration":
                results.append(Result("S3-BPA", name, FAIL, "no bucket-level public access block"))
            else:
                results.append(Result("S3-BPA", name, UNKNOWN, f"read failed: {_code(exc)}"))
        # Default encryption: report the algorithm; KMS with a key is the stronger setting.
        try:
            rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
            key = rules[0]["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID")
            # With require_kms the desired state is SSE-KMS: SSE-S3 still encrypts, but it is drift.
            drift = require_kms and not algo.startswith("aws:kms")
            results.append(
                Result(
                    "S3-ENCRYPTION",
                    name,
                    FAIL if drift else PASS,
                    (f"drift: default {algo}, expected aws:kms" if drift else f"default {algo}")
                    + (" with a customer key" if key else ""),
                    {"algorithm": algo, "customer_key": bool(key)},
                )
            )
        except ClientError as exc:
            if _code(exc) == "ServerSideEncryptionConfigurationNotFoundError":
                results.append(Result("S3-ENCRYPTION", name, FAIL, "no default encryption configuration"))
            else:
                results.append(Result("S3-ENCRYPTION", name, UNKNOWN, f"read failed: {_code(exc)}"))
        # TLS-only: a Deny on aws:SecureTransport=false.
        try:
            policy = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
            tls = any(
                st.get("Effect") == "Deny"
                and str(st.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport", "")).lower() == "false"
                for st in policy.get("Statement", [])
            )
            results.append(
                Result("S3-TLS-ONLY", name, PASS if tls else FAIL, "deny without TLS" if tls else "no TLS-only deny")
            )
        except ClientError as exc:
            if _code(exc) == "NoSuchBucketPolicy":
                results.append(Result("S3-TLS-ONLY", name, FAIL, "no bucket policy"))
            else:
                results.append(Result("S3-TLS-ONLY", name, UNKNOWN, f"read failed: {_code(exc)}"))
    if not results:
        results.append(Result("S3-INVENTORY", "account", NA, "no buckets in scope"))
    return results


def security_group_controls(ec2: Any, tag_filter: dict[str, str]) -> list[Result]:
    try:
        pages = ec2.get_paginator("describe_security_groups").paginate()
        groups = [g for page in pages for g in page["SecurityGroups"]]
    except ClientError as exc:
        return [Result("SG-INGRESS", "region", UNKNOWN, f"DescribeSecurityGroups failed: {_code(exc)}")]
    results = []
    for g in groups:
        if tag_filter and not _tags_match(g.get("Tags", []), tag_filter):
            continue
        open_ports = []
        for perm in g.get("IpPermissions", []):
            world = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])) or any(
                r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", [])
            )
            if not world:
                continue
            lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
            if perm.get("IpProtocol") == "-1" or not (lo == hi and lo in SAFE_PUBLIC_PORTS):
                open_ports.append("all" if perm.get("IpProtocol") == "-1" else f"{lo}-{hi}")
        results.append(
            Result(
                "SG-INGRESS",
                g["GroupId"],
                FAIL if open_ports else PASS,
                f"open to the internet on {', '.join(open_ports)}" if open_ports else "no broad ingress beyond 80/443",
            )
        )
    return results or [Result("SG-INGRESS", "region", NA, "no security groups in scope")]


def credential_report_controls(iam: Any, show_users: bool, now: dt.datetime | None = None) -> list[Result]:
    now = now or dt.datetime.now(dt.UTC)
    try:
        for _ in range(10):
            if iam.generate_credential_report()["State"] == "COMPLETE":
                break
            time.sleep(1)
        raw = iam.get_credential_report()["Content"]
    except ClientError as exc:
        return [Result("IAM-CREDENTIALS", "account", UNKNOWN, f"credential report unavailable: {_code(exc)}")]
    rows = list(csv.DictReader(io.StringIO(raw.decode() if isinstance(raw, bytes) else raw)))
    results = []
    root = next((r for r in rows if r["user"] == "<root_account>"), None)
    if root is not None:
        keys = root.get("access_key_1_active") == "true" or root.get("access_key_2_active") == "true"
        results.append(
            Result(
                "IAM-ROOT-KEYS",
                "root",
                FAIL if keys else PASS,
                "root has access keys" if keys else "no root access keys",
            )
        )
        mfa = root.get("mfa_active") == "true"
        # A classic root reports password_enabled "not_supported". "false" means the root password was removed
        # (centrally managed root access); with no keys either, nobody can sign in as root, so MFA has nothing to guard.
        locked = root.get("password_enabled") == "false" and not keys
        if mfa:
            results.append(Result("IAM-ROOT-MFA", "root", PASS, "MFA on root"))
        elif locked:
            results.append(Result("IAM-ROOT-MFA", "root", PASS, "root has no password and no access keys"))
        else:
            results.append(Result("IAM-ROOT-MFA", "root", FAIL, "root can sign in without MFA"))
    no_mfa, old_keys = [], []
    for r in rows:
        if r["user"] == "<root_account>":
            continue
        if r.get("password_enabled") == "true" and r.get("mfa_active") != "true":
            no_mfa.append(r["user"])
        for n in ("1", "2"):
            rotated = r.get(f"access_key_{n}_last_rotated", "N/A")
            if r.get(f"access_key_{n}_active") == "true" and rotated not in ("N/A", ""):
                age = (now - dt.datetime.fromisoformat(rotated.replace("Z", "+00:00"))).days
                if age > KEY_MAX_AGE_DAYS:
                    old_keys.append(r["user"])

    def who(users: list[str]) -> dict[str, Any]:
        return {"users": sorted(set(users))} if show_users else {"count": len(set(users))}

    results.append(
        Result(
            "IAM-CONSOLE-MFA",
            "iam users",
            FAIL if no_mfa else PASS,
            f"{len(set(no_mfa))} console user(s) without MFA" if no_mfa else "every console user has MFA",
            who(no_mfa),
        )
    )
    results.append(
        Result(
            "IAM-KEY-AGE",
            "iam users",
            FAIL if old_keys else PASS,
            f"{len(set(old_keys))} user(s) with keys older than {KEY_MAX_AGE_DAYS} days"
            if old_keys
            else f"no active key older than {KEY_MAX_AGE_DAYS} days",
            who(old_keys),
        )
    )
    return results


def cloudtrail_controls(ct: Any) -> list[Result]:
    try:
        trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    except ClientError as exc:
        return [Result("CLOUDTRAIL", "account", UNKNOWN, f"DescribeTrails failed: {_code(exc)}")]
    logging_multi = []
    for t in trails:
        if not t.get("IsMultiRegionTrail"):
            continue
        try:
            if ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging"):
                logging_multi.append(t["Name"])
        except ClientError:
            continue
    if logging_multi:
        return [Result("CLOUDTRAIL", "account", PASS, f"multi-region trail logging: {', '.join(logging_multi)}")]
    return [Result("CLOUDTRAIL", "account", FAIL, "no logging multi-region trail (90-day event history only)")]


def run(
    session: Any, region: str, tag_filter: dict[str, str], show_users: bool = False, require_kms: bool = False
) -> Report:
    report = Report("assure security", {"region": region, "tags": tag_filter, "require_kms": require_kms})
    report.add(*s3_controls(session.client("s3", region_name=region), tag_filter, require_kms))
    report.add(*security_group_controls(session.client("ec2", region_name=region), tag_filter))
    report.add(*credential_report_controls(session.client("iam"), show_users))
    report.add(*cloudtrail_controls(session.client("cloudtrail", region_name=region)))
    return report
