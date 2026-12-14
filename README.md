<div align="center">

# 🛡️ PR Guardian

**A reusable Claude Agent Skill (`SKILL.md`) for deterministic secret scanning and structured Pull Request reviews.**

[![Agent Skill](https://img.shields.io/badge/Claude-Agent_Skill-D97757?style=for-the-badge&logo=anthropic&logoColor=white)](./SKILL.md)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](./scripts/scan_diff.py)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-2EA043?style=for-the-badge)](#cli--ci-usage)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](./LICENSE)

[Features](#-features) • [How It Works](#-how-it-works) • [Installation](#-installation) • [Detection Rules](#-detection-rules) • [CLI & CI Usage](#-cli--ci-usage) • [Tests](#-running-tests)

</div>

---

**PR Guardian** teaches Claude how to audit `git diff` outputs and Pull Requests like a senior security-minded reviewer. Instead of relying solely on LLM intuition, it pairs a **zero-dependency Python pre-scanner** ([`scripts/scan_diff.py`](./scripts/scan_diff.py)) with a disciplined review rubric ([`SKILL.md`](./SKILL.md)) and an on-demand OWASP checklist ([`references/security-checklist.md`](./references/security-checklist.md)).

## ✨ Features

- **🔍 Added-Line Precision:** Parses unified diffs and tracks exact `file:line` numbers for `+` lines only — deleting an old leaked key never triggers a false alarm.
- **🔒 Safe Secret Redaction:** Automatically masks matched credentials (`AKIA****CDEF`) in both Markdown and JSON reports so audit logs never re-leak secrets.
- **🧠 Low-Noise Filtering:** Ignores common placeholders (`example`, `your_`, `placeholder`), skips code-style warnings in documentation (`.md`, `.rst`, `.txt`), and skips debug/hardcoded-secret noise in test files.
- **📦 Progressive Disclosure:** Keeps `SKILL.md` compact and loads [`references/security-checklist.md`](./references/security-checklist.md) only when reviewing auth, SQL, file paths, or outbound requests.
- **⚙️ CI/CD Ready:** Works standalone from the terminal or GitHub Actions with `--format json`, `--stdin`, `--diff-file`, `--base`, and `--fail-on` exit codes.

## 🧭 How It Works

```mermaid
flowchart LR
    A["git diff / PR Patch"] --> B["scripts/scan_diff.py"]
    B --> C{"Deterministic Pre-Scan"}
    C -->|"Critical / Warning / Nit"| D["Claude Context & Code Read"]
    E["references/security-checklist.md"] -.->|"Loaded on demand"| D
    D --> F["Structured PR Guardian Report"]
```

1. **Deterministic Pre-Scan:** Claude runs `scan_diff.py` first to catch credential patterns, risky calls, and debug leftovers reliably.
2. **Context Inspection:** Claude reads surrounding code, callers, and tests for any flagged hunks instead of guessing from a single diff line.
3. **Rubric-Ranked Report:** Findings are delivered with verified `file:line` references, severity (`Critical`, `Warning`, `Nit`), and minimal concrete fixes.

## 🚀 Installation

### Claude Code — Personal Skill (All Projects)

Clone the repository into your user skills directory:

```bash
git clone https://github.com/saviasoradev/pr-guardian.git ~/.claude/skills/pr-guardian
```

<details>
<summary>Windows PowerShell command</summary>

```powershell
git clone https://github.com/saviasoradev/pr-guardian.git "$HOME\.claude\skills\pr-guardian"
```

</details>

### Project-Scoped (Claude Code or Antigravity)

Install inside your repository so your whole team shares the skill:

```bash
# Claude Code
git clone https://github.com/saviasoradev/pr-guardian.git .claude/skills/pr-guardian

# Antigravity / Agent Skills
git clone https://github.com/saviasoradev/pr-guardian.git .agents/skills/pr-guardian
```

## 💬 Using with Claude

Once installed, prompt Claude naturally in your project:

- *"Review my staged changes with `pr-guardian`."*
- *"Audit the diff between `origin/main` and `HEAD` for security issues and missing tests."*
- *"Check this patch before I open a Pull Request."*

<details>
<summary>📋 Example Output (Click to expand)</summary>

```markdown
## PR Guardian Summary

- **Pre-scan:** 1 Critical | 1 Warning | 0 Nit
- **Verdict:** Request Changes

### Findings

#### [Critical] Possible AI / SaaS API key (`SEC-AI-API-KEY`) — `src/client.py:14`
- **Issue:** A hardcoded API key (`KEY = "sk-a****cdef"`) was added to source control.
- **Fix:** Rotate the exposed key and read it via `os.environ["ANTHROPIC_API_KEY"]`.

#### [Warning] Potential SQL string interpolation (`SEC-SQL-INTERPOLATION`) — `src/users.py:42`
- **Issue:** User-controlled `email` is interpolated directly into an f-string SQL query.
- **Fix:** Use a parameterized query (`cursor.execute("SELECT * FROM users WHERE email = %s", (email,))`).
```

</details>

## 🛡️ Detection Rules

| Rule ID | Severity | What It Catches | Scope |
| :--- | :---: | :--- | :--- |
| `SEC-AWS-KEY` | `Critical` | AWS Access Key IDs (`AKIA...`, `ASIA...`) | All files |
| `SEC-PRIVATE-KEY` | `Critical` | PEM private key headers (`RSA`, `EC`, `OPENSSH`, `DSA`, `PGP`) | All files |
| `SEC-GITHUB-TOKEN` | `Critical` | GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) | All files |
| `SEC-AI-API-KEY` | `Critical` | Anthropic (`sk-ant-...`), OpenAI/Stripe (`sk-...`), Google (`AIza...`) keys | All files |
| `SEC-HARDCODED-SECRET` | `Critical` | Hardcoded `password`, `secret`, `api_key`, `access_token`, etc. | Non-test files |
| `SEC-SHELL-INJECTION` | `Warning` | `shell=True` and `os.system(...)` calls | Source code |
| `SEC-DYNAMIC-EVAL` | `Warning` | `eval(...)`, `exec(...)`, `new Function(...)` | Source code |
| `SEC-TLS-DISABLED` | `Warning` | `verify=False` and `rejectUnauthorized: false` | Source code |
| `SEC-SQL-INTERPOLATION` | `Warning` | SQL `SELECT`/`INSERT`/`UPDATE`/`DELETE` built with f-strings, `%`, or `+` | Source code |
| `NIT-DEBUG-LEFTOVER` | `Nit` | `console.log(...)`, `debugger;`, `breakpoint()`, `pdb.set_trace()` | Source code |

## 💻 CLI & CI Usage

The scanner requires **Python 3.10+** and has **zero external dependencies**.

```bash
# Scan staged changes (falls back to unstaged working tree diff)
python scripts/scan_diff.py

# Compare HEAD against main and fail if any critical or warning findings exist
python scripts/scan_diff.py --base origin/main --fail-on warning

# Scan a patch file and output machine-readable JSON
python scripts/scan_diff.py --diff-file changes.patch --format json

# Read diff from stdin
git diff | python scripts/scan_diff.py --stdin
```

<details>
<summary>⚡ GitHub Actions Workflow Example</summary>

```yaml
name: PR Guardian Pre-Scan

on:
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Scan PR diff for secrets and security footguns
        run: python scripts/scan_diff.py --base "origin/${{ github.base_ref }}" --fail-on critical
```

</details>

## 📁 Repository Structure

```text
pr-guardian/
├── SKILL.md                        # Main Claude Skill instructions & severity rubric
├── README.md                       # Documentation, installation & CLI usage
├── LICENSE                         # MIT License
├── references/
│   └── security-checklist.md       # On-demand OWASP & reliability checklist
├── scripts/
│   └── scan_diff.py                # Zero-dependency unified diff scanner
└── tests/
    └── test_scan_diff.py           # Unit test suite
```

## 🧪 Running Tests

```bash
python -m unittest discover -s tests -v
```

## 📄 License

Distributed under the [MIT License](./LICENSE).
