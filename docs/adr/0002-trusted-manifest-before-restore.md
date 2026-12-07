# ADR 0002: Verify the copy against a trusted manifest before restoring

Status: accepted (2026-12-07)

A restore from a corrupted or swapped backup can overwrite a healthy target with bad data. The backup step
writes a manifest with the SHA-256 of the dump at creation time; the recovery step computes the hash of the
copy it actually has (after the S3 round trip) and refuses to restore on a mismatch. The restore target must
be a different database from the source. After the restore, business invariants are checked, because a
byte-identical copy of bad data is still bad data.

Signing the manifest (for example with KMS) would also protect against an attacker who can rewrite both files;
that is a next step, not implemented.
