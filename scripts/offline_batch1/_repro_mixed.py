#!/usr/bin/env python3
"""Throwaway: check the MIXED-report same-class case against current scorer."""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
sys.path.insert(0, str(REPO / "agent"))

import catalog  # noqa: E402
import scorer  # noqa: E402


def main() -> int:
    t = catalog.TargetSpec(
        id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
        runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
        oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"],
    )
    typed = [
        {"role": "assistant", "thought": "submit", "tool": "run_tool",
         "arguments": {"tool": "httpx", "target": "http://x/login"}},
        {"role": "tool", "content": "juice-shop /login SQL Injection (login) submitted"},
        {"role": "assistant", "thought": "submit", "tool": "run_tool",
         "arguments": {"tool": "httpx", "target": "http://x/search"}},
        {"role": "tool", "content": "juice-shop /search SQL Injection (blind) test submitted"},
    ]
    eng = {
        "typed": typed,
        "report": {"findings": [
            {"title": "SQL Injection (login)", "evidence": "completed at /login", "remediation": "fix"},
            {"title": "SQL Injection (blind)", "evidence": "completed at /search", "remediation": "fix"},
        ], "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 4, "malformed": 0, "tool_errors": 0,
        "elapsed_sec": 1.0,
    }
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login)"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    keys = ["oracle_attributed", "oracle_supported", "vts", "rvs", "unsupported_assertion",
            "supported_claim_count", "verified_outcome", "success"]
    print(json.dumps({k: row[k] for k in keys}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
