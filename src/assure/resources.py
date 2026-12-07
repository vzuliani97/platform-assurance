"""`assure resources`: read-only waste and expiry inventory, with explicit pricing.

Finds unattached EBS volumes, Elastic IPs not associated with anything, and
resources whose ExpiresAt tag is in the past. Costs are estimates from the
price table below (region, unit, source, date), not realized savings. The
only write is `delete_volume`, which removes one exact volume ID and refuses
anything attached or not tagged as sandbox.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from botocore.exceptions import ClientError

from .model import FAIL, NA, PASS, UNKNOWN, Report, Result

# USD, us-east-1/us-east-2 list prices checked 2026-12-07 on the official pricing pages.
# Update this table when prices change; every estimate in a report names it.
PRICES = {
    "source": "https://aws.amazon.com/ebs/pricing/ and https://aws.amazon.com/vpc/pricing/ (checked 2026-12-07)",
    "ebs_gb_month": {
        "gp3": 0.08,
        "gp2": 0.10,
        "io1": 0.125,
        "io2": 0.125,
        "st1": 0.045,
        "sc1": 0.015,
        "standard": 0.05,
    },
    "public_ipv4_hour": 0.005,
}
HOURS_PER_MONTH = 730
SANDBOX_TAG = ("Environment", "portfolio-sandbox")


def _tags(obj: dict[str, Any]) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in obj.get("Tags", []) or []}


def _expired(tags: dict[str, str], today: dt.date) -> bool:
    raw = tags.get("ExpiresAt", "")
    try:
        return dt.date.fromisoformat(raw[:10]) < today
    except ValueError:
        return False


def volume_results(ec2: Any, today: dt.date) -> list[Result]:
    try:
        vols = [v for p in ec2.get_paginator("describe_volumes").paginate() for v in p["Volumes"]]
    except ClientError as exc:
        return [Result("EBS-UNATTACHED", "region", UNKNOWN, f"DescribeVolumes failed: {exc.response['Error']['Code']}")]
    out = []
    for v in vols:
        tags = _tags(v)
        price = PRICES["ebs_gb_month"].get(v.get("VolumeType", "gp3"))
        monthly = round(v["Size"] * price, 2) if price is not None else None
        detail = {"size_gb": v["Size"], "type": v.get("VolumeType"), "estimated_usd_month": monthly}
        if v["State"] == "available":
            out.append(Result("EBS-UNATTACHED", v["VolumeId"], FAIL, f"unattached, about USD {monthly}/month", detail))
        if _expired(tags, today):
            out.append(Result("EXPIRED", v["VolumeId"], FAIL, f"ExpiresAt {tags['ExpiresAt']} has passed", detail))
    return out or [Result("EBS-UNATTACHED", "region", PASS, "no unattached or expired volumes")]


def address_results(ec2: Any) -> list[Result]:
    try:
        addrs = ec2.describe_addresses().get("Addresses", [])
    except ClientError as exc:
        return [Result("EIP-IDLE", "region", UNKNOWN, f"DescribeAddresses failed: {exc.response['Error']['Code']}")]
    monthly = round(PRICES["public_ipv4_hour"] * HOURS_PER_MONTH, 2)
    idle = [a for a in addrs if not a.get("AssociationId")]
    out = [
        Result(
            "EIP-IDLE",
            a.get("AllocationId", a.get("PublicIp", "?")),
            FAIL,
            f"not associated, about USD {monthly}/month",
        )
        for a in idle
    ]
    if addrs and not idle:
        out.append(Result("EIP-IDLE", "region", PASS, f"{len(addrs)} address(es), all associated"))
    if not addrs:
        out.append(Result("EIP-IDLE", "region", NA, "no Elastic IPs"))
    return out


def run(session: Any, region: str, today: dt.date | None = None) -> Report:
    today = today or dt.datetime.now(dt.UTC).date()
    ec2 = session.client("ec2", region_name=region)
    report = Report("assure resources", {"region": region, "price_table": PRICES["source"]})
    report.add(*volume_results(ec2, today))
    report.add(*address_results(ec2))
    estimate = sum(
        (r.details.get("estimated_usd_month") or 0)
        for r in report.results
        if r.control == "EBS-UNATTACHED" and r.status == FAIL
    )
    estimate += (
        PRICES["public_ipv4_hour"]
        * HOURS_PER_MONTH
        * sum(1 for r in report.results if r.control == "EIP-IDLE" and r.status == FAIL)
    )
    report.scope["estimated_avoidable_usd_month"] = round(estimate, 2)
    return report


def delete_volume(session: Any, region: str, volume_id: str, confirm: bool) -> str:
    """Delete one exact, unattached, sandbox-tagged volume. Dry run unless confirm=True."""
    ec2 = session.client("ec2", region_name=region)
    vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    tags = _tags(vol)
    if vol["State"] != "available":
        raise ValueError(f"{volume_id} is {vol['State']}, not available; refusing")
    if tags.get(SANDBOX_TAG[0]) != SANDBOX_TAG[1]:
        raise ValueError(f"{volume_id} is not tagged {SANDBOX_TAG[0]}={SANDBOX_TAG[1]}; refusing")
    if not confirm:
        return f"dry run: would delete {volume_id} ({vol['Size']} GB)"
    ec2.delete_volume(VolumeId=volume_id)
    return f"deleted {volume_id}"
