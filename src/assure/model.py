"""Result model shared by every command.

A control result is PASS, FAIL, UNKNOWN or NA, always with a reason. A call
that fails (denied, throttled, timed out) is UNKNOWN, never PASS: a scanner
that cannot see something must not report it as fine.
"""

from __future__ import annotations

import datetime as dt
import html
import json
from dataclasses import asdict, dataclass, field
from typing import Any

PASS, FAIL, UNKNOWN, NA = "PASS", "FAIL", "UNKNOWN", "NA"


@dataclass
class Result:
    control: str
    resource: str
    status: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Report:
    command: str
    scope: dict[str, Any]
    results: list[Result] = field(default_factory=list)
    started_utc: str = field(default_factory=lambda: dt.datetime.now(dt.UTC).isoformat(timespec="seconds"))

    def add(self, *results: Result) -> None:
        self.results.extend(results)

    def summary(self) -> dict[str, int]:
        out = {PASS: 0, FAIL: 0, UNKNOWN: 0, NA: 0}
        for r in self.results:
            out[r.status] += 1
        return out

    def to_json(self) -> str:
        return json.dumps(
            {
                "command": self.command,
                "scope": self.scope,
                "started_utc": self.started_utc,
                "summary": self.summary(),
                "results": [asdict(r) for r in self.results],
            },
            indent=2,
            default=str,
        )

    def to_html(self) -> str:
        # Every value that came from AWS or from the user is escaped.
        e = html.escape
        rows = "".join(
            f"<tr class='{e(r.status.lower())}'><td>{e(r.status)}</td><td>{e(r.control)}</td>"
            f"<td>{e(r.resource)}</td><td>{e(r.reason)}</td></tr>"
            for r in self.results
        )
        summary = ", ".join(f"{k}: {v}" for k, v in self.summary().items())
        return (
            "<!DOCTYPE html><html lang='en'><meta charset='utf-8'>"
            f"<title>{e(self.command)} report</title>"
            "<style>body{font:14px system-ui;margin:24px}table{border-collapse:collapse;width:100%}"
            "td,th{border:1px solid #ccc;padding:6px;text-align:left}.fail td:first-child{color:#b00020}"
            ".pass td:first-child{color:#1b5e20}.unknown td:first-child{color:#8a6d00}</style>"
            f"<h1>{e(self.command)}</h1><p>Started {e(self.started_utc)} · Scope {e(json.dumps(self.scope))}</p>"
            f"<p><strong>{e(summary)}</strong></p>"
            "<table><tr><th>Status</th><th>Control</th><th>Resource</th><th>Reason</th></tr>"
            f"{rows}</table></html>"
        )
