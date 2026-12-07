import datetime as dt

import boto3
import pytest
from moto import mock_aws

from assure import resources
from assure.model import FAIL, NA, PASS

TODAY = dt.date(2026, 12, 7)


def _vol(ec2, size, tags=None, vtype="gp3"):
    extra = {}
    if tags:
        extra["TagSpecifications"] = [
            {"ResourceType": "volume", "Tags": [{"Key": k, "Value": v} for k, v in tags.items()]}
        ]
    return ec2.create_volume(AvailabilityZone="us-east-1a", Size=size, VolumeType=vtype, **extra)["VolumeId"]


@mock_aws
def test_unattached_and_expired_volumes_with_cost():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    v1 = _vol(ec2, 10, {"ExpiresAt": "2026-12-01"})
    report = resources.run(boto3.Session(), "us-east-1", today=TODAY)
    found = {(r.control, r.resource): r for r in report.results}
    assert found[("EBS-UNATTACHED", v1)].status == FAIL
    assert found[("EBS-UNATTACHED", v1)].details["estimated_usd_month"] == 0.8
    assert found[("EXPIRED", v1)].status == FAIL
    assert report.scope["estimated_avoidable_usd_month"] == 0.8


@mock_aws
def test_idle_elastic_ip_is_reported():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    report = resources.run(boto3.Session(), "us-east-1", today=TODAY)
    eip = [r for r in report.results if r.control == "EIP-IDLE"]
    assert eip[0].resource == alloc and eip[0].status == FAIL
    assert report.scope["estimated_avoidable_usd_month"] == 3.65


@mock_aws
def test_clean_region():
    report = resources.run(boto3.Session(), "us-east-1", today=TODAY)
    assert {r.status for r in report.results} <= {PASS, NA}


@mock_aws
def test_delete_volume_guards():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    session = boto3.Session()
    untagged = _vol(ec2, 1)
    with pytest.raises(ValueError, match="not tagged"):
        resources.delete_volume(session, "us-east-1", untagged, confirm=True)
    sandbox = _vol(ec2, 1, {"Environment": "portfolio-sandbox"})
    assert resources.delete_volume(session, "us-east-1", sandbox, confirm=False).startswith("dry run")
    assert len(ec2.describe_volumes()["Volumes"]) == 2
    assert resources.delete_volume(session, "us-east-1", sandbox, confirm=True) == f"deleted {sandbox}"
    assert [v["VolumeId"] for v in ec2.describe_volumes()["Volumes"]] == [untagged]
