# PR Guardian (`pr-guardian`)

A reusable **Claude Agent Skill** (`SKILL.md`) for reviewing `git diff` outputs and Pull Requests. It pairs deterministic pre-scanning (`scripts/scan_diff.py`, zero third-party dependencies) with a focused OWASP/quality review workflow so Claude catches leaked credentials, injection risks, performance traps, and missing tests in a consistent report.

## Features

- **Deterministic Secret & Footgun Scanner:** Scans added diff lines (never removed lines) for AWS/GitHub/AI API keys, private keys, hardcoded passwords, `shell=True`, `eval`/`exec`, disabled TLS verification, SQL string interpolation, and debug leftovers.
- **Safe Redaction:** Masks detected secret previews in reports so findings never re-leak credentials.
- **Progressive Disclosure:** Keeps `SKILL.md` lean and puts deeper OWASP/reliability rules in `references/security-checklist.md`.
- **CI-Ready CLI:** Supports `--format json`, `--diff-file`, `--stdin`, `--base <ref>`, and `--fail-on critical|warning`.

## Repository Structure

```text
pr-guardian/
├── SKILL.md                        # Claude Skill instructions & severity rubric
├── README.md
├── LICENSE
├── scripts/
│   └── scan_diff.py                # Zero-dependency unified diff scanner
├── references/
│   └── security-checklist.md       # OWASP & reliability checklist
└── tests/
    └── test_scan_diff.py           # Unit tests for the scanner
```

## Installation

### Claude Code (Personal Skill)

Copy or clone this repository into your Claude skills directory:

```bash
git clone https://github.com/saviasoradev/pr-guardian.git ~/.claude/skills/pr-guardian
```

### Project-Scoped (Claude Code or Antigravity)

Place it inside your project's `.claude/skills/pr-guardian` or `.agents/skills/pr-guardian` directory so your whole team shares it.

## Usage

Once installed, ask Claude naturally:

- *"Review my staged changes with pr-guardian."*
- *"Audit the diff between `main` and `HEAD` for security and test gaps."*

You can also run the scanner directly:

```bash
# Scan staged or working tree diff
python scripts/scan_diff.py

# Compare current branch to main and fail CI on critical issues
python scripts/scan_diff.py --base origin/main --fail-on critical

# Output JSON from a patch file
python scripts/scan_diff.py --diff-file pr.patch --format json
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT
