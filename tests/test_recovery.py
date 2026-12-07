import boto3
import pytest
from moto import mock_aws

from assure import recovery
from assure.model import FAIL, PASS


def _by_control(report):
    out = {}
    for r in report.results:
        out.setdefault(r.control, []).append(r.status)
    return out


def test_backup_restore_and_invariants(databases, tmp_path):
    src, dst = databases
    report = recovery.run(src, dst, tmp_path)
    statuses = _by_control(report)
    assert statuses["RECOVERY-INTEGRITY"] == [PASS]
    assert statuses["RECOVERY-ROWS"] == [PASS, PASS, PASS]
    assert statuses["RECOVERY-FK"] == [PASS]
    assert statuses["RECOVERY-INVARIANT"] == [PASS]
    assert report.scope["data_loss_seconds_vs_checkpoint"] == 0
    assert report.scope["rto_seconds"] > 0


def test_round_trip_through_encrypted_s3(databases, tmp_path):
    src, dst = databases
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="backups")
        key = boto3.client("kms", region_name="us-east-1").create_key()["KeyMetadata"]["Arn"]
        report = recovery.run(src, dst, tmp_path, s3=s3, bucket="backups", kms_key=key)
        stored = s3.list_objects_v2(Bucket="backups")["Contents"]
        head = s3.head_object(Bucket="backups", Key=stored[0]["Key"])
    assert report.summary()[FAIL] == 0
    assert len(stored) == 2  # dump + manifest
    assert head["ServerSideEncryption"] == "aws:kms"


def test_corrupted_copy_is_refused_and_target_untouched(databases, tmp_path):
    src, dst = databases
    report = recovery.run(src, dst, tmp_path, tamper=True)
    assert [r.status for r in report.results] == [FAIL]
    assert report.results[0].control == "RECOVERY-INTEGRITY"
    # The target was never written.
    assert recovery._psql(dst, "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'") == "0"


def test_detects_broken_invariant_in_the_source(databases, tmp_path):
    src, dst = databases
    recovery._psql(src, "UPDATE invoices SET total_minor = total_minor + 1 WHERE id = 7")
    report = recovery.run(src, dst, tmp_path)
    inv = [r for r in report.results if r.control == "RECOVERY-INVARIANT"][0]
    assert inv.status == FAIL
    assert inv.reason.startswith("1 invoice")


def test_refuses_to_restore_over_the_source(databases, tmp_path):
    src, _ = databases
    with pytest.raises(ValueError, match="source"):
        recovery.run(src, src, tmp_path)
