# PR Guardian Security & Quality Checklist

Load this reference when reviewing changes involving auth, data access, APIs,
file handling, or external integrations.

## 1. Secrets & Sensitive Data
- No hardcoded API keys, private keys, JWT secrets, OAuth client secrets, or
  database passwords.
- No `.env` files, credential JSON blobs, or sensitive values logged in
  exceptions or debug statements.

## 2. Injection & Input Validation
- **SQL:** Use parameterized queries / prepared statements; never interpolate
  user input with f-strings, `%`, or string concatenation.
- **Command Execution:** Avoid `shell=True` with dynamic strings; pass argument
  lists to `subprocess.run(..., shell=False)`.
- **Path Traversal:** Normalize and verify user-supplied paths stay within an
  allowed base directory before reading or writing.
- **XSS / HTML:** Escape or sanitize untrusted content before rendering as HTML.

## 3. Auth, Access Control & Transport
- Enforce authentication and object-level authorization (`user.id == owner_id`)
  server-side on every protected endpoint.
- Never disable certificate verification (`verify=False`,
  `rejectUnauthorized: false`) in production code.
- Validate webhook signatures and redirect URLs against an allowlist.

## 4. Reliability & Performance
- **N+1 Queries:** Watch for database or HTTP calls inside loops over
  collections.
- **Unbounded Work:** Paginate queries, bound batch sizes, and set timeouts on
  outbound network requests.
- **Error Handling:** Avoid bare `except:` or empty `catch` blocks that hide
  failures; preserve context or fail explicitly.
