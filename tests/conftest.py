import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

ADMIN_DSN = os.environ.get("PG_ADMIN_DSN", "postgresql://postgres@localhost:55432/postgres")


def _psql(dsn, sql):
    subprocess.run(["psql", dsn, "-v", "ON_ERROR_STOP=1", "-qc", sql], check=True, capture_output=True)


@pytest.fixture(autouse=True)
def fake_aws_env(monkeypatch):
    for k, v in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(k, v)


@pytest.fixture
def databases():
    """Two throwaway databases on the test server: a seeded source and an empty target."""
    try:
        _psql(ADMIN_DSN, "SELECT 1")
    except (subprocess.CalledProcessError, FileNotFoundError):
        pytest.skip("no PostgreSQL test server (set PG_ADMIN_DSN)")
    suffix = uuid.uuid4().hex[:8]
    src, dst = f"src_{suffix}", f"dst_{suffix}"
    base = ADMIN_DSN.rsplit("/", 1)[0]
    for name in (src, dst):
        _psql(ADMIN_DSN, f"CREATE DATABASE {name}")
    subprocess.run(
        ["psql", f"{base}/{src}", "-v", "ON_ERROR_STOP=1", "-q", "-f", str(ROOT / "fixtures" / "billing_seed.sql")],
        check=True,
        capture_output=True,
    )
    yield f"{base}/{src}", f"{base}/{dst}"
    for name in (src, dst):
        _psql(ADMIN_DSN, f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
