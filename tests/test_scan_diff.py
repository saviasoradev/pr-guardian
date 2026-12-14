"""Unit tests for scripts/scan_diff.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import scan_diff  # noqa: E402


def make_diff(file_path: str, added_lines: list[str], start_line: int = 10) -> str:
    """Build a minimal unified diff string for testing."""
    body = "\n".join(f"+{line}" for line in added_lines)
    count = len(added_lines)
    return (
        f"diff --git a/{file_path} b/{file_path}\n"
        f"index 1111111..2222222 100644\n"
        f"--- a/{file_path}\n"
        f"+++ b/{file_path}\n"
        f"@@ -{start_line},0 +{start_line},{count} @@\n"
        f"{body}\n"
    )


class ScanDiffTests(unittest.TestCase):
    def test_detects_and_redacts_aws_key(self) -> None:
        fake_key = "AKIA" + "1234567890ABCDEF"
        diff = make_diff("src/config.py", [f'AWS_KEY = "{fake_key}"'], start_line=15)

        findings = scan_diff.scan_diff(diff)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.rule_id, "SEC-AWS-KEY")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.file_path, "src/config.py")
        self.assertEqual(finding.line_number, 15)
        self.assertNotIn(fake_key, finding.snippet)
        self.assertIn("****", finding.snippet)

    def test_detects_github_token_and_private_key(self) -> None:
        fake_gh = "ghp_" + "AbCdEf1234567890GhIjKl"
        fake_pem = "-----BEGIN " + "PRIVATE KEY-----"
        diff = make_diff("deploy/creds.txt", [fake_gh, fake_pem], start_line=1)

        findings = scan_diff.scan_diff(diff)
        rule_ids = {f.rule_id for f in findings}

        self.assertIn("SEC-GITHUB-TOKEN", rule_ids)
        self.assertIn("SEC-PRIVATE-KEY", rule_ids)
        for f in findings:
            self.assertNotIn(fake_gh, f.snippet)

    def test_ignores_deleted_lines_and_placeholders(self) -> None:
        fake_key = "AKIA" + "9999888877776666"
        diff = (
            "diff --git a/src/settings.py b/src/settings.py\n"
            "--- a/src/settings.py\n"
            "+++ b/src/settings.py\n"
            "@@ -5,2 +5,2 @@\n"
            f'-AWS_KEY = "{fake_key}"\n'
            '+AWS_KEY = os.environ["AWS_KEY"]\n'
            '+API_KEY = "your_placeholder_key_here"\n'
        )

        findings = scan_diff.scan_diff(diff)
        self.assertEqual(findings, [])

    def test_detects_warning_and_nit_rules_and_skips_test_files(self) -> None:
        prod_diff = make_diff(
            "app/db.py",
            [
                'subprocess.run(cmd, shell=True)',
                'query = f"SELECT * FROM users WHERE id = {user_id}"',
                'requests.get(url, verify=False)',
                'breakpoint()',
            ],
            start_line=20,
        )
        test_diff = make_diff(
            "tests/test_db.py",
            [
                'subprocess.run("echo ok", shell=True)',
                'breakpoint()',
            ],
            start_line=1,
        )

        prod_findings = scan_diff.scan_diff(prod_diff)
        self.assertEqual(
            [f.rule_id for f in prod_findings],
            [
                "SEC-SHELL-INJECTION",
                "SEC-SQL-INTERPOLATION",
                "SEC-TLS-DISABLED",
                "NIT-DEBUG-LEFTOVER",
            ],
        )
        self.assertEqual([f.line_number for f in prod_findings], [20, 21, 22, 23])

        test_findings = scan_diff.scan_diff(test_diff)
        self.assertEqual(test_findings, [])

    def test_doc_files_skip_code_warnings_but_still_catch_secrets(self) -> None:
        fake_gh = "ghp_" + "AbCdEf1234567890GhIjKl"
        doc_diff = make_diff(
            "docs/guide.md",
            [
                "Avoid `shell=True` and `verify=False` and `console.log()`.",
                f"Accidental token: {fake_gh}",
            ],
            start_line=1,
        )

        findings = scan_diff.scan_diff(doc_diff)
        self.assertEqual([f.rule_id for f in findings], ["SEC-GITHUB-TOKEN"])

    def test_tracks_line_numbers_across_context_lines(self) -> None:
        diff = (
            "diff --git a/src/main.js b/src/main.js\n"
            "--- a/src/main.js\n"
            "+++ b/src/main.js\n"
            "@@ -10,4 +10,5 @@\n"
            " const a = 1;\n"
            "-const old = 2;\n"
            " const b = 3;\n"
            "+console.log(b);\n"
        )

        findings = scan_diff.scan_diff(diff)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line_number, 12)

    def test_cli_diff_file_json_and_fail_on(self) -> None:
        fake_ai = "sk-ant-" + "api03_" + "1234567890abcdef"
        diff = make_diff("src/client.py", [f'KEY = "{fake_ai}"'], start_line=3)

        with tempfile.TemporaryDirectory() as tmp:
            patch_path = Path(tmp) / "pr.patch"
            patch_path.write_text(diff, encoding="utf-8")

            import io
            from contextlib import redirect_stdout

            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = scan_diff.main(
                    [
                        "--diff-file",
                        str(patch_path),
                        "--format",
                        "json",
                        "--fail-on",
                        "critical",
                    ]
                )

            self.assertEqual(exit_code, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["summary"]["critical"], 1)
            self.assertEqual(payload["findings"][0]["rule_id"], "SEC-AI-API-KEY")
            self.assertNotIn(fake_ai, payload["findings"][0]["snippet"])


if __name__ == "__main__":
    unittest.main()
