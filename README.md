# Platform Assurance

[![ci](https://github.com/vzuliani97/platform-assurance/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vzuliani97/platform-assurance/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/vzuliani97/platform-assurance/badge)](https://scorecard.dev/viewer/?uri=github.com/vzuliani97/platform-assurance)

A small Python CLI that answers three operational questions with evidence instead of opinions. Personal
portfolio project; it complements Prowler and Security Hub rather than replacing them.

| Command | Question | Writes anything? |
|---|---|---|
| `assure security` | Are the few controls my sandbox depends on in place? | No |
| `assure resources` | What is idle or expired, and what does it cost? | Only `--delete-volume ID --confirm` |
| `assure recovery` | Can I restore this database, and is the copy correct? | Only the restore target (never the source) |

Every result is `PASS`, `FAIL`, `UNKNOWN` or `NA` with a reason. A failed or denied API call is `UNKNOWN`,
never `PASS`. Output is JSON on stdout and optionally an HTML report with every value escaped.

## What each command checks

**security** (read-only; one account and region; optional `--tag Key=Value` filter)
- S3: all four Block Public Access settings, default encryption (and whether a customer key is used), TLS-only
  bucket policy.
- Security groups: ingress from `0.0.0.0/0` or `::/0` beyond ports 80/443.
- IAM credential report: root access keys and MFA, console users without MFA, active keys older than 90 days.
  Names are reduced to counts unless `--show-users` is passed.
- CloudTrail: a multi-region trail that is logging.

**resources** (read-only unless asked)
- Unattached EBS volumes and Elastic IPs that are not associated, with an estimated monthly cost.
- Anything whose `ExpiresAt` tag is in the past.
- The price table, its source and the date it was checked are in `src/assure/resources.py` and in every
  report. Estimates are avoidable cost, not realized savings.
- `--delete-volume ID` deletes one exact volume, only if it is unattached and tagged
  `Environment=portfolio-sandbox`. Dry run unless `--confirm`.

**recovery** (PostgreSQL)
1. Records the source checkpoint (row counts, newest invoice) and makes a `pg_dump` with a SHA-256 manifest.
2. Optionally round-trips the dump through S3 with SSE-KMS, so the restore uses the stored copy.
3. Verifies the copy against the manifest. **A mismatch stops the restore**; the target is not touched.
4. Restores into a different database (refuses the source) and checks row counts, foreign keys and the
   invariant *invoice total = sum of its lines*.
5. Reports RTO (recovery start to validation done) and data loss against the checkpoint.

## Results

| Check | Where | Result |
|---|---|---|
| Verified restore of 200 synthetic invoices | local PostgreSQL 16 | 6/6 PASS, RTO 0.19 s, data loss 0 s |
| Corrupted copy (`--tamper`) | local PostgreSQL 16 | restore refused: checksum mismatch, target untouched |
| Both drills on every push | GitHub Actions, PostgreSQL 18 service and client | 6/6 PASS, RTO 0.29 s; tampered copy refused ([run](https://github.com/vzuliani97/platform-assurance/actions/runs/47829742021)) |
| Posture scan of the sandbox account | AWS us-east-2, read-only OIDC role | first run 7 PASS, 2 FAIL (one was no multi-region trail) ([run](https://github.com/vzuliani97/platform-assurance/actions/runs/47835328804)) |
| Finding fixed through IaC | AWS | audit trail added to the bootstrap stack ([PR](https://github.com/vzuliani97/cloud-event-gateway/pull/7)); rescan 14 PASS, 1 FAIL (an owner action, tracked privately) ([run](https://github.com/vzuliani97/platform-assurance/actions/runs/47840205103)) |
| False positive fixed in the tool | AWS | root has no password and no keys (centrally managed root), so root MFA is not a finding ([PR](https://github.com/vzuliani97/platform-assurance/pull/2)); MFA also added to the owner's sign-in; rescan **15 PASS, 0 FAIL** ([run](https://github.com/vzuliani97/platform-assurance/actions/runs/47845693668)) |
| C-01 encryption drift on a private tagged bucket | AWS | PASS (SSE-KMS) → FAIL "drift: AES256, expected aws:kms" → PASS after restoring |
| C-04 expired 1 GiB sandbox volume | AWS | found (unattached + expired, USD 0.08/month), dry run, deleted by exact ID |
| C-02/C-03 restore through S3 with SSE-KMS | AWS S3 + PostgreSQL 18 on the runner | 6/6 PASS, RTO 1.05 s, data loss 0 s; corrupted copy refused |
| Fixture cleanup | AWS | 0 residual fixtures |
| Unit and integration tests | moto and PostgreSQL | 22 tests |

Use a `pg_dump`/`pg_restore` of the same major version as the server: a newer dump can contain settings an
older server rejects (CI hit this with a 18 client and a 16 server). A local PostgreSQL restore is not an RDS restore, and a 200-invoice dataset says nothing about large databases.

## The AWS drill

`.github/workflows/aws-drill.yml` runs everything above against the sandbox account: manual dispatch, protected
`aws-sandbox` environment with a required reviewer, OIDC into `portfolio-github-assurance` (defined in the
[bootstrap stack](https://github.com/vzuliani97/cloud-event-gateway/blob/main/bootstrap/portfolio-bootstrap.yaml)).
That role is `SecurityAudit` plus four narrow writes: a `pa-drift-*` bucket, backups under `assurance/`, and one
EBS volume that can only be created with the sandbox tags and deleted while it still has them. Reports are
published with `--redact`, which replaces account IDs; the posture report itself is not published (only its counts),
because it describes weaknesses of a real account. An `always()` cleanup fails the run on any leftover.

## Run it

```bash
pip install --require-hashes -r requirements/dev.txt
PYTHONPATH=src pytest -q                        # PG tests need PG_ADMIN_DSN or skip
PYTHONPATH=src python -m assure.cli security  --region us-east-2 --html security.html
PYTHONPATH=src python -m assure.cli resources --region us-east-2
PYTHONPATH=src python -m assure.cli recovery  --source-dsn postgresql://…/billing \
    --restore-dsn postgresql://…/billing_restore --bucket my-backups --kms-key alias/backups
```

Use a read-only role for `security` and `resources` (AWS `SecurityAudit` plus `ViewOnlyAccess` covers them).

## Decisions
- [ADR 0001](docs/adr/0001-unknown-is-not-pass.md): errors are UNKNOWN, never PASS.
- [ADR 0002](docs/adr/0002-trusted-manifest-before-restore.md): verify against a trusted manifest before restoring.

AI-assisted implementation (Claude); reviewed and run by the author. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
