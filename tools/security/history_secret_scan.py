#!/usr/bin/env python3
"""History-aware high-signal secret scanner.

Scans all reachable Git blobs without printing secret values.
Outputs only finding class, blob id, representative path, and whether the blob
is present at HEAD.

This is a bounded high-signal scanner, not a substitute for commercial secret
scanning or credential-provider revocation checks.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

MAX_BLOB_BYTES = 5 * 1024 * 1024
REPORT_PATH = Path("history-secret-scan.json")

PATTERNS = {
    "azure_sas_signature": re.compile(rb"(?i)[?&]sig=[A-Za-z0-9%+/_=-]{20,}"),
    "azure_storage_account_key": re.compile(rb"(?i)AccountKey=[A-Za-z0-9+/=]{20,}"),
    "aws_access_key_id": re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(rb"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"),
    "private_key_header": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "openai_api_key_like": re.compile(rb"\bsk-[A-Za-z0-9_-]{20,}\b"),
}

# Known files that intentionally contain detector signatures rather than keys.
PRIVATE_KEY_HEADER_DETECTOR_PATHS = {
    "azure/landing-zone/validation/Invoke-Step2D3PreDeploymentValidation.ps1",
}

SELF_PATHS = {
    "tools/security/history_secret_scan.py",
}


def run(*args: str) -> str:
    return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL)


def object_paths() -> tuple[list[str], dict[str, set[str]]]:
    raw = run("git", "rev-list", "--objects", "--all")
    shas: list[str] = []
    paths: dict[str, set[str]] = defaultdict(set)
    seen: set[str] = set()

    for line in raw.splitlines():
        if not line:
            continue
        parts = line.split(" ", 1)
        sha = parts[0]
        if sha not in seen:
            seen.add(sha)
            shas.append(sha)
        if len(parts) == 2 and parts[1]:
            paths[sha].add(parts[1])
    return shas, paths


def object_metadata(shas: list[str]) -> dict[str, tuple[str, int]]:
    proc = subprocess.run(
        ["git", "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
        input="\n".join(shas) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    meta: dict[str, tuple[str, int]] = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        sha, kind, size = parts
        try:
            meta[sha] = (kind, int(size))
        except ValueError:
            continue
    return meta


def head_blob_shas() -> set[str]:
    try:
        raw = run("git", "ls-tree", "-r", "HEAD")
    except subprocess.CalledProcessError:
        return set()
    result: set[str] = set()
    for line in raw.splitlines():
        left = line.split("\t", 1)[0]
        fields = left.split()
        if len(fields) >= 3 and fields[1] == "blob":
            result.add(fields[2])
    return result


def read_blobs(shas: list[str]):
    proc = subprocess.Popen(
        ["git", "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None

    for sha in shas:
        proc.stdin.write((sha + "\n").encode("ascii"))
    proc.stdin.close()

    for requested_sha in shas:
        header = proc.stdout.readline()
        if not header:
            break
        fields = header.decode("ascii", errors="replace").strip().split()
        if len(fields) < 3:
            continue
        returned_sha, kind, size_text = fields[:3]
        try:
            size = int(size_text)
        except ValueError:
            continue
        data = proc.stdout.read(size)
        proc.stdout.read(1)  # trailing newline
        yield requested_sha, returned_sha, kind, data

    proc.wait()
    if proc.returncode not in (0, None):
        raise RuntimeError(f"git cat-file exited with {proc.returncode}")


def should_suppress(pattern: str, paths: set[str]) -> bool:
    if paths and paths.issubset(SELF_PATHS):
        return True
    if pattern == "private_key_header" and paths:
        return paths.issubset(PRIVATE_KEY_HEADER_DETECTOR_PATHS | SELF_PATHS)
    return False


def main() -> int:
    shas, paths_by_sha = object_paths()
    meta = object_metadata(shas)
    current = head_blob_shas()

    blob_shas = [
        sha
        for sha in shas
        if meta.get(sha, ("", 0))[0] == "blob"
        and meta.get(sha, ("", 0))[1] <= MAX_BLOB_BYTES
    ]

    findings = []
    scanned = 0

    for requested_sha, returned_sha, kind, data in read_blobs(blob_shas):
        if kind != "blob":
            continue
        scanned += 1
        paths = paths_by_sha.get(requested_sha, set())

        for pattern_name, regex in PATTERNS.items():
            if should_suppress(pattern_name, paths):
                continue
            matches = list(regex.finditer(data))
            if not matches:
                continue
            findings.append(
                {
                    "pattern": pattern_name,
                    "blob_sha": returned_sha,
                    "representative_path": sorted(paths)[0] if paths else None,
                    "path_count": len(paths),
                    "match_count": len(matches),
                    "present_at_head": returned_sha in current,
                }
            )

    findings.sort(
        key=lambda item: (
            not item["present_at_head"],
            item["pattern"],
            item["representative_path"] or "",
            item["blob_sha"],
        )
    )

    report = {
        "scanner": "bounded-history-high-signal-v1",
        "max_blob_bytes": MAX_BLOB_BYTES,
        "reachable_objects": len(shas),
        "scanned_blobs": scanned,
        "finding_count": len(findings),
        "head_finding_count": sum(1 for f in findings if f["present_at_head"]),
        "historical_only_finding_count": sum(1 for f in findings if not f["present_at_head"]),
        "findings": findings,
        "important_boundary": (
            "No secret values are written to this report. A finding means a pattern "
            "matched; it does not establish that the credential is valid or currently active."
        ),
    }

    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        json.dumps(
            {
                "reachable_objects": report["reachable_objects"],
                "scanned_blobs": report["scanned_blobs"],
                "finding_count": report["finding_count"],
                "head_finding_count": report["head_finding_count"],
                "historical_only_finding_count": report["historical_only_finding_count"],
            },
            indent=2,
        )
    )

    # This is an audit/reporting workflow. Current-tree enforcement is handled by
    # platform-security-gate.yml; historical findings require review, rotation,
    # and possibly a separately governed history rewrite.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
