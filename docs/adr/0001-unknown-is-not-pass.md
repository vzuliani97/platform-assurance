# ADR 0001: An error is UNKNOWN, never PASS

Status: accepted (2026-12-07)

A security check that cannot read a resource has learned nothing about it. Reporting PASS would hide exactly
the resources an attacker or a misconfiguration made unreadable. Every API failure becomes UNKNOWN with the
AWS error code, and the exit code treats only FAIL as a failure so UNKNOWN results are reviewed, not ignored
silently. The same rule drove a review change in my Prowler contribution (prowler-cloud/prowler#13704).
