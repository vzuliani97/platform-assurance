import datetime as dt
import json

import boto3
from moto import mock_aws

from assure import security
from assure.model import FAIL, NA, PASS, UNKNOWN


@mock_aws
def test_s3_controls_pass_and_fail():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="good")
    s3.put_public_access_block(
        Bucket="good",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_policy(
        Bucket="good",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": ["arn:aws:s3:::good", "arn:aws:s3:::good/*"],
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ],
            }
        ),
    )
    s3.create_bucket(Bucket="bad")
    res = {(r.control, r.resource): r for r in security.s3_controls(s3, {})}
    assert res[("S3-BPA", "good")].status == PASS
    assert res[("S3-TLS-ONLY", "good")].status == PASS
    assert res[("S3-BPA", "bad")].status == FAIL
    assert res[("S3-TLS-ONLY", "bad")].status == FAIL


@mock_aws
def test_s3_tag_filter_limits_scope():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="mine")
    s3.put_bucket_tagging(Bucket="mine", Tagging={"TagSet": [{"Key": "Project", "Value": "x"}]})
    s3.create_bucket(Bucket="other")
    resources = {r.resource for r in security.s3_controls(s3, {"Project": "x"})}
    assert resources == {"mine"}


@mock_aws
def test_security_group_world_open_ssh_fails_https_passes():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    ssh = ec2.create_security_group(GroupName="ssh", Description="d", VpcId=vpc)["GroupId"]
    web = ec2.create_security_group(GroupName="web", Description="d", VpcId=vpc)["GroupId"]
    for gid, port in ((ssh, 22), (web, 443)):
        ec2.authorize_security_group_ingress(
            GroupId=gid,
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
            ],
        )
    res = {r.resource: r for r in security.security_group_controls(ec2, {})}
    assert res[ssh].status == FAIL and "22-22" in res[ssh].reason
    assert res[web].status == PASS


@mock_aws
def test_credential_report_hides_names_by_default():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Synthetic-Passw0rd!")
    results = {r.control: r for r in security.credential_report_controls(iam, show_users=False)}
    assert results["IAM-CONSOLE-MFA"].status == FAIL
    assert results["IAM-CONSOLE-MFA"].details == {"count": 1}
    shown = {r.control: r for r in security.credential_report_controls(iam, show_users=True)}
    assert shown["IAM-CONSOLE-MFA"].details == {"users": ["alice"]}


@mock_aws
def test_old_access_key_fails():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="ci")
    iam.create_access_key(UserName="ci")
    later = dt.datetime.now(dt.UTC) + dt.timedelta(days=120)
    results = {r.control: r for r in security.credential_report_controls(iam, False, now=later)}
    assert results["IAM-KEY-AGE"].status == FAIL


@mock_aws
def test_cloudtrail_missing_then_logging():
    ct = boto3.client("cloudtrail", region_name="us-east-1")
    assert security.cloudtrail_controls(ct)[0].status == FAIL
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="trail-logs")
    ct.create_trail(Name="org", S3BucketName="trail-logs", IsMultiRegionTrail=True)
    ct.start_logging(Name="org")
    assert security.cloudtrail_controls(ct)[0].status == PASS


def test_api_failure_is_unknown_never_pass():
    class Denied:
        def list_buckets(self):
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListBuckets")

    [result] = security.s3_controls(Denied(), {})
    assert result.status == UNKNOWN


@mock_aws
def test_full_run_and_escaped_html():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="xyz-bucket")
    report = security.run(boto3.Session(), "us-east-1", {})
    assert report.summary()[PASS] + report.summary()[FAIL] + report.summary()[NA] > 0
    report.results[0].reason = "<script>alert(1)</script>"
    assert "<script>" not in report.to_html()


@mock_aws
def test_require_kms_reports_sse_s3_as_drift_and_kms_as_pass():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="fixture")

    def put(algo):
        s3.put_bucket_encryption(
            Bucket="fixture",
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": algo}}]
            },
        )

    def status(require_kms):
        return {r.control: r for r in security.s3_controls(s3, {}, require_kms)}["S3-ENCRYPTION"]

    put("aws:kms")
    assert status(True).status == PASS
    put("AES256")
    assert status(False).status == PASS  # encrypted, so not a failure by default
    drift = status(True)
    assert drift.status == FAIL and "drift" in drift.reason


class FakeIam:
    def __init__(self, root_row: str):
        header = (
            "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,"
            "password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,"
            "access_key_2_active,access_key_2_last_rotated"
        )
        self.content = f"{header}\n{root_row}\n".encode()

    def generate_credential_report(self):
        return {"State": "COMPLETE"}

    def get_credential_report(self):
        return {"Content": self.content}


def _root_mfa(row):
    return {r.control: r for r in security.credential_report_controls(FakeIam(row), False)}["IAM-ROOT-MFA"]


def test_root_without_password_or_keys_is_locked_not_a_finding():
    # What a real account with centrally managed root access returned: no password, no keys, no MFA.
    locked = _root_mfa("<root_account>,arn:aws:iam::123456789012:root,x,false,N/A,N/A,N/A,false,false,N/A,false,N/A")
    assert locked.status == PASS and "no password" in locked.reason


def test_classic_root_without_mfa_still_fails():
    row = "<root_account>,arn:aws:iam::123456789012:root,x,not_supported,N/A,N/A,N/A,false,false,N/A,false,N/A"
    assert _root_mfa(row).status == FAIL
    keyed = "<root_account>,arn:aws:iam::123456789012:root,x,false,N/A,N/A,N/A,false,true,N/A,false,N/A"
    assert _root_mfa(keyed).status == FAIL  # keys can be used without a password
