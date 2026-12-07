# Security policy

This is a personal portfolio project. It only reads from accounts it is pointed at, except two explicit
writes: deleting one sandbox-tagged EBS volume by exact ID (dry run by default) and uploading backups to an S3
bucket you name.

## Reporting a vulnerability

Please report privately through GitHub's private vulnerability reporting:
https://github.com/vzuliani97/platform-assurance/security/advisories/new

Do not open a public issue for a vulnerability, and do not test against any deployment you do not own.

## What to expect

- Acknowledgement within 5 business days.
- An assessment and, if confirmed, a fix or mitigation plan within 30 days.
- Credit in the release notes if you want it.

## Supported versions

Only the latest version on `main` is supported.
