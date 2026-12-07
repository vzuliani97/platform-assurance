import json

import boto3
from moto import mock_aws

from assure import cli


@mock_aws
def test_resources_cli_writes_json_and_html(tmp_path, capsys):
    boto3.client("ec2", region_name="us-east-1").allocate_address(Domain="vpc")
    code = cli.main(["resources", "--region", "us-east-1", "--html", str(tmp_path / "r.html")])
    out = json.loads(capsys.readouterr().out)
    assert code == 1  # one FAIL: the idle address
    assert out["summary"]["FAIL"] == 1
    assert (tmp_path / "r.html").read_text().startswith("<!DOCTYPE html>")


def test_bad_tag_filter_is_a_usage_error():
    import pytest

    with pytest.raises(SystemExit):
        cli.main(["security", "--region", "us-east-1", "--tag", "novalue"])
