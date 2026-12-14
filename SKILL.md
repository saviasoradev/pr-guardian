---
name: pr-guardian
description: >-
  Review git diffs and Pull Requests for leaked secrets, OWASP security risks,
  performance pitfalls, and missing tests using deterministic diff scanning
  and a structured severity report. Use when the user asks to review a PR,
  audit staged changes, check a diff before committing, or inspect code changes
  for security and quality issues.
---

# PR Guardian

Perform a disciplined, evidence-backed code and security review of a `git diff`
or Pull Request, producing an actionable report ranked by severity.

## Workflow

1. **Run the deterministic pre-scan first.**
   Execute [scan_diff.py](./scripts/scan_diff.py) against the target diff so
   secret patterns and common risky constructs are caught reliably before
   manual analysis:

   ```bash
   # Audit staged changes (or unstaged changes if staging is empty)
   python scripts/scan_diff.py

   # Audit a branch diff against main
   python scripts/scan_diff.py --base origin/main

   # Audit a saved patch file in JSON format
   python scripts/scan_diff.py --diff-file changes.patch --format json
   ```

2. **Inspect the full diff context.**
   Read the changed files around any flagged lines, plus related callers,
   schemas, and tests. Never judge a change from a single diff hunk in isolation.

3. **Apply the security and performance checklist.**
   Consult [security-checklist.md](./references/security-checklist.md) when the
   diff touches authentication, authorization, database queries, external HTTP
   calls, file paths, or user-controlled input.

4. **Check test coverage for behavior changes.**
   Verify whether new branches, edge cases, bug fixes, or error paths added in
   the diff have corresponding tests. Flag missing regression tests as
   `Warning`.

5. **Deliver a concise, structured review.**
   - Do not repeat raw secret values; show only redacted previews.
   - Cite exact `file:line` locations from the diff.
   - Only report issues you directly verified in the changed code.

## Severity Rubric

- **Critical:** Exposed credentials/secrets, authentication or authorization
  bypasses, injection vulnerabilities (SQL/command/XSS), broken TLS checks, or
  data-loss bugs. Must block merge.
- **Warning:** Performance traps (e.g., N+1 queries, unbounded loops/fetches),
  swallowed errors, race conditions, unsafe defaults, or missing tests for
  non-trivial logic.
- **Nit:** Debug leftovers (`console.log`, `breakpoint()`), dead code, or minor
  clarity improvements.

## Output Format

```markdown
## PR Guardian Summary

- **Pre-scan:** <counts by severity or "0 findings">
- **Verdict:** Approve | Request Changes | Comment

### Findings

#### [Critical] <Short Title> — `path/to/file.py:42`
- **Issue:** <What is wrong and why it matters>
- **Fix:** <Minimal concrete fix>

#### [Warning] <Short Title> — `path/to/file.ts:18`
- **Issue:** <What is wrong and why it matters>
- **Fix:** <Minimal concrete fix>
```

If no issues are found across the diff and checklist, state that explicitly and
list the files and checks verified.
