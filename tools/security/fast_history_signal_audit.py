#!/usr/bin/env python3
"""Fast redacted history signal audit using Git's -G pickaxe search."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

PATTERNS = {
    "azure_sas_signature": r"[?&]sig=[A-Za-z0-9%+/_=-]{20,}",
    "azure_storage_account_key": r"AccountKey=[A-Za-z0-9+/=]{20,}",
    "aws_access_key_id": r"(AKIA|ASIA)[0-9A-Z]{16}",
    "github_token": r"gh[pousr]_[A-Za-z0-9_]{30,}",
    "private_key_header": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "openai_api_key_like": r"sk-[A-Za-z0-9_-]{20,}",
}

SELF_PATHS = {
    "tools/security/history_secret_scan.py",
    "tools/security/fast_history_signal_audit.py",
    ".github/workflows/platform-security-gate.yml",
    ".github/workflows/full-history-secret-audit.yml",
    ".github/workflows/fast-history-signal-audit.yml",
}

PRIVATE_KEY_DETECTOR_PATHS = set()

REPORT=Path("fast-history-signal-audit.json")


def history_hits(regex: str):
    proc=subprocess.run(
        ["git","log","--all","--format=COMMIT:%H","--name-only","-G"+regex,"--"],
        text=True,capture_output=True,check=True,
    )
    commit=None
    hits=[]
    for raw in proc.stdout.splitlines():
        line=raw.strip()
        if not line:
            continue
        if line.startswith("COMMIT:"):
            commit=line.split(":",1)[1]
            continue
        if commit:
            hits.append((commit,line))
    return hits


def current_head_has(regex: str, path: str) -> bool:
    proc=subprocess.run(
        ["git","grep","-qE",regex,"HEAD","--",path],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
    )
    return proc.returncode == 0


def main():
    findings=[]
    seen=set()
    for pattern,regex in PATTERNS.items():
        for commit,path in history_hits(regex):
            if path in SELF_PATHS:
                continue
            if pattern=="private_key_header" and path in PRIVATE_KEY_DETECTOR_PATHS:
                continue
            key=(pattern,commit,path)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "pattern":pattern,
                "commit":commit,
                "path":path,
                "present_at_head":current_head_has(regex,path),
            })
    findings.sort(key=lambda x:(x["pattern"],x["path"],x["commit"]))
    report={
        "scanner":"git-differential-history-signal-v1",
        "finding_count":len(findings),
        "head_finding_count":sum(1 for x in findings if x["present_at_head"]),
        "historical_only_finding_count":sum(1 for x in findings if not x["present_at_head"]),
        "findings":findings,
        "boundary":"No matched secret value is written to this report. Findings require validity/expiry assessment."
    }
    REPORT.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({
        "finding_count":report["finding_count"],
        "head_finding_count":report["head_finding_count"],
        "historical_only_finding_count":report["historical_only_finding_count"],
    },indent=2))

if __name__=="__main__":
    main()
