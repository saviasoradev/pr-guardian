#!/usr/bin/env python3
"""Deterministic unified-diff scanner for the PR Guardian Claude Skill.

Scans added lines in a git diff (or patch file / stdin) for leaked secrets,
common security footguns, and debug leftovers. Uses only Python stdlib.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Sequence

SEVERITY_ORDER = {"critical": 3, "warning": 2, "nit": 1}

PLACEHOLDER_TOKENS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "replace_me",
    "your_",
    "<your",
    "xxxx",
    "test_key",
    "fake_",
)

DIFF_FILE_HEADER_RE = re.compile(r"^\+\+\+ b/(.+)$")
DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True)
class Rule:
    """Definition of a single diff-scanning rule."""

    rule_id: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    remediation: str
    redact_match: bool = False
    ignore_placeholders: bool = False
    skip_test_files: bool = False
    skip_doc_files: bool = False


@dataclass(frozen=True)
class Finding:
    """Single rule match discovered on an added diff line."""

    rule_id: str
    severity: str
    title: str
    file_path: str
    line_number: int
    snippet: str
    remediation: str


RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="SEC-AWS-KEY",
        severity="critical",
        title="Possible AWS Access Key ID",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        remediation="Remove the key, rotate it in IAM, and load credentials from the environment or a secret manager.",
        redact_match=True,
        ignore_placeholders=True,
    ),
    Rule(
        rule_id="SEC-PRIVATE-KEY",
        severity="critical",
        title="Private key material in diff",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
        ),
        remediation="Never commit private keys. Remove it from git history, revoke/rotate the key, and store it outside the repo.",
        redact_match=True,
    ),
    Rule(
        rule_id="SEC-GITHUB-TOKEN",
        severity="critical",
        title="Possible GitHub token",
        pattern=re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
        remediation="Revoke the token in GitHub Settings and inject it via GitHub Actions secrets or environment variables.",
        redact_match=True,
        ignore_placeholders=True,
    ),
    Rule(
        rule_id="SEC-AI-API-KEY",
        severity="critical",
        title="Possible AI / SaaS API key",
        pattern=re.compile(
            r"\b(?:sk-ant-[A-Za-z0-9\-_]{16,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{35})\b"
        ),
        remediation="Rotate the exposed API key immediately and read it from an environment variable at runtime.",
        redact_match=True,
        ignore_placeholders=True,
    ),
    Rule(
        rule_id="SEC-HARDCODED-SECRET",
        severity="critical",
        title="Possible hardcoded secret assignment",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|secret|api_key|apikey|access_token|auth_token|private_key)\b"
            r"\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
        ),
        remediation="Move sensitive literals to environment variables or a secrets vault; keep only placeholder names in `.env.example`.",
        redact_match=True,
        ignore_placeholders=True,
        skip_test_files=True,
    ),
    Rule(
        rule_id="SEC-SHELL-INJECTION",
        severity="warning",
        title="Dynamic shell execution risk",
        pattern=re.compile(r"(?:\bshell\s*=\s*True\b|\bos\.system\s*\()"),
        remediation="Pass an argument list to subprocess with shell disabled rather than invoking a shell string.",
        skip_test_files=True,
        skip_doc_files=True,
    ),
    Rule(
        rule_id="SEC-DYNAMIC-EVAL",
        severity="warning",
        title="Dynamic code evaluation (`eval`/`exec`/`new Function`)",
        pattern=re.compile(r"(?:\b(?:eval|exec)\s*\(|new\s+Function\s*\()"),
        remediation="Replace dynamic evaluation with safe parsing (`json.loads`, `ast.literal_eval`, or explicit dispatch).",
        skip_test_files=True,
        skip_doc_files=True,
    ),
    Rule(
        rule_id="SEC-TLS-DISABLED",
        severity="warning",
        title="TLS certificate verification disabled",
        pattern=re.compile(
            r"(?:\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b)"
        ),
        remediation="Enable TLS verification and configure a custom CA bundle if internal certificates are needed.",
        skip_test_files=True,
        skip_doc_files=True,
    ),
    Rule(
        rule_id="SEC-SQL-INTERPOLATION",
        severity="warning",
        title="Potential SQL string interpolation",
        pattern=re.compile(
            r"(?i)(?:f[\"']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{|"
            r"[\"']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*(?:\+|%\s*\())"
        ),
        remediation="Use parameterized queries (`?`, `%s`, `$1`) instead of formatting values into SQL strings.",
        skip_test_files=True,
        skip_doc_files=True,
    ),
    Rule(
        rule_id="NIT-DEBUG-LEFTOVER",
        severity="nit",
        title="Debug statement leftover",
        pattern=re.compile(
            r"(?:\bconsole\.log\s*\(|\bdebugger\s*;|\bbreakpoint\s*\(|\bpdb\.set_trace\s*\()"
        ),
        remediation="Remove temporary debug statements or replace them with structured logging.",
        skip_test_files=True,
        skip_doc_files=True,
    ),
)


def is_doc_file(file_path: str) -> bool:
    """Return True if the path is a documentation/prose file."""
    return Path(file_path).suffix.lower() in {".md", ".mdx", ".rst", ".txt"}


def is_test_file(file_path: str) -> bool:
    """Return True if the path clearly belongs to automated tests or fixtures."""
    normalized = file_path.replace("\\", "/").lower()
    parts = normalized.split("/")
    filename = parts[-1] if parts else ""
    return (
        any(p in {"test", "tests", "__tests__", "fixtures"} for p in parts[:-1])
        or filename.startswith("test_")
        or filename.endswith(("_test.py", ".test.ts", ".test.js", ".spec.ts", ".spec.js"))
    )


def looks_like_placeholder(text: str) -> bool:
    """Return True if matched text contains common placeholder/dummy indicators."""
    lowered = text.lower()
    if any(token in lowered for token in PLACEHOLDER_TOKENS):
        return True
    # Repeated single-character dummy values such as "********" or "00000000"
    stripped = text.strip("\"' ")
    return len(set(stripped)) <= 2 and len(stripped) >= 6


def redact_text(line: str, match: re.Match[str]) -> str:
    """Mask the matched secret value inside a line preview."""
    target = match.group(1) if match.lastindex else match.group(0)
    if len(target) <= 8:
        masked = "*" * len(target)
    else:
        masked = f"{target[:4]}****{target[-4:]}"
    return line.replace(target, masked).strip()


def iter_added_lines(diff_text: str) -> Iterable[tuple[str, int, str]]:
    """Yield `(file_path, new_line_number, line_content)` for every added line."""
    current_file: str | None = None
    new_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            current_file = None
            new_line = 0
            continue

        if raw_line == "+++ /dev/null":
            current_file = None
            continue

        header_match = DIFF_FILE_HEADER_RE.match(raw_line)
        if header_match:
            current_file = header_match.group(1)
            continue

        hunk_match = DIFF_HUNK_RE.match(raw_line)
        if hunk_match:
            new_line = int(hunk_match.group(1))
            continue

        if current_file is None or new_line == 0:
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            yield current_file, new_line, raw_line[1:]
            new_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            continue
        elif raw_line.startswith(" "):
            new_line += 1


def scan_diff(diff_text: str, rules: Sequence[Rule] = RULES) -> list[Finding]:
    """Scan unified diff text and return sorted findings."""
    findings: list[Finding] = []

    for file_path, line_number, content in iter_added_lines(diff_text):
        test_file = is_test_file(file_path)
        doc_file = is_doc_file(file_path)
        for rule in rules:
            if rule.skip_test_files and test_file:
                continue
            if rule.skip_doc_files and doc_file:
                continue

            match = rule.pattern.search(content)
            if not match:
                continue

            matched_value = match.group(1) if match.lastindex else match.group(0)
            if rule.ignore_placeholders and looks_like_placeholder(matched_value):
                continue

            snippet = (
                redact_text(content, match)
                if rule.redact_match
                else content.strip()
            )
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    title=rule.title,
                    file_path=file_path,
                    line_number=line_number,
                    snippet=snippet[:160],
                    remediation=rule.remediation,
                )
            )

    findings.sort(
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.file_path, f.line_number, f.rule_id)
    )
    return findings


def read_git_diff(base_ref: str | None) -> str:
    """Read diff output from git (branch diff, staged changes, or working tree)."""
    if base_ref:
        cmd = ["git", "diff", "--no-color", f"{base_ref}...HEAD"]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "git diff failed")
        return result.stdout

    staged = subprocess.run(
        ["git", "diff", "--no-color", "--cached"],
        capture_output=True,
        text=True,
        check=False,
    )
    if staged.returncode != 0:
        raise RuntimeError(staged.stderr.strip() or "git diff --cached failed")
    if staged.stdout.strip():
        return staged.stdout

    unstaged = subprocess.run(
        ["git", "diff", "--no-color"],
        capture_output=True,
        text=True,
        check=False,
    )
    if unstaged.returncode != 0:
        raise RuntimeError(unstaged.stderr.strip() or "git diff failed")
    return unstaged.stdout


def format_markdown(findings: Sequence[Finding]) -> str:
    """Render findings as a concise Markdown report."""
    counts = {
        sev: sum(1 for f in findings if f.severity == sev)
        for sev in ("critical", "warning", "nit")
    }
    lines = [
        "## PR Guardian Pre-Scan",
        "",
        f"- **Critical:** {counts['critical']} | **Warning:** {counts['warning']} | **Nit:** {counts['nit']}",
    ]

    if not findings:
        lines.extend(["", "No deterministic issues detected in added lines."])
        return "\n".join(lines)

    lines.append("")
    for f in findings:
        lines.extend(
            [
                f"### [{f.severity.upper()}] {f.title} (`{f.rule_id}`) — `{f.file_path}:{f.line_number}`",
                f"- **Snippet:** `{f.snippet}`",
                f"- **Fix:** {f.remediation}",
                "",
            ]
        )
    return "\n".join(lines).rstrip()


def format_json(findings: Sequence[Finding]) -> str:
    """Render findings as a JSON payload."""
    payload = {
        "summary": {
            "total": len(findings),
            "critical": sum(1 for f in findings if f.severity == "critical"),
            "warning": sum(1 for f in findings if f.severity == "warning"),
            "nit": sum(1 for f in findings if f.severity == "nit"),
        },
        "findings": [asdict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def should_fail(findings: Sequence[Finding], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the fail-on threshold."""
    if fail_on == "none":
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Scan a unified git diff for secrets, security risks, and debug leftovers."
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--diff-file",
        type=Path,
        help="Path to a unified diff or patch file.",
    )
    source.add_argument(
        "--stdin",
        action="store_true",
        help="Read unified diff text from standard input.",
    )
    source.add_argument(
        "--base",
        help="Compare HEAD against a base git ref (e.g. origin/main).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "critical", "warning", "nit"),
        default="none",
        help="Exit with code 1 if findings at or above this severity exist.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.diff_file is not None:
            diff_text = args.diff_file.read_text(encoding="utf-8", errors="replace")
        elif args.stdin:
            diff_text = sys.stdin.read()
        else:
            diff_text = read_git_diff(args.base)
    except (OSError, RuntimeError) as exc:
        print(f"Error reading diff: {exc}", file=sys.stderr)
        return 2

    findings = scan_diff(diff_text)
    output = (
        format_json(findings) if args.format == "json" else format_markdown(findings)
    )
    print(output)
    return 1 if should_fail(findings, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
