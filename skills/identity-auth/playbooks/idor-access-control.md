# IDOR / Broken Access Control — Playbook

## Classification
- **OWASP Top 10:** A01 — Broken Access Control
- **CWE:** CWE-639 (Insecure Direct Object Reference), CWE-284 (Improper Access Control)
- **Severity:** High / Critical
- **Scope:** Unauthorized read/write of other users' data, privilege escalation
- **Standards:** WSTG v4.2 §4.5, ASVS 5.0 V4, API Top 10 2023 API1 (BOLA — ~40% of API attacks, #1 since 2019)

## Types

| Type | Description | Detection Hint |
|------|-------------|----------------|
| **IDOR (Horizontal)** | Access another user's resource by changing an identifier (e.g., `?id=1` → `?id=2`) | Foreign object data served to the challenger (diff against the owner baseline) |
| **Privilege Escalation (Vertical)** | Access admin-level functionality as a regular user | Response reveals admin-only data or actions |
| **Mass Assignment (Property-level)** | Manipulate hidden/read-only fields in API requests (e.g., `"role":"admin"`) | API accepts fields it should ignore — see `mass-assignment.md` |
| **Role Manipulation** | Change role/group in JWT, cookie, or request header to gain elevated access | Server trusts client-supplied role |

## Matrix Engine

Record every candidate as one JSON row appended to `state/authz-matrix.json`
(engagement-relative; it is runtime tracking state, so it lives in `state/`, not
`evidence/`). Initialize it once per engagement as an empty JSON array if
absent. Five dimensions: `role × endpoint × object-id × property × verb`.
`property` is `""` on object-level cells; `obj_id` is `""` on property-level
(mass-assignment) cells.

One JSON object per test cell:

```json
{"role": "", "endpoint": "", "method": "", "obj_id": "", "property": "", "identity": "", "status": 0, "expected": "", "actual": "", "verdict": "confirmed|blocked|needs-review"}
```

- `role` — the role the endpoint requires for legitimate access.
- `endpoint` / `method` — the exact path and HTTP verb under test.
- `obj_id` — the object identifier the request references.
- `property` — populated only for property-level (mass-assignment) cells.
- `identity` — `id1` or `id2`: the identity that actually sent the request (Two-Identity Discipline).
- `status` — observed HTTP status; `0` until the request is made.
- `expected` / `actual` — predicted vs. observed outcome, one phrase each.
- `verdict` — `confirmed`, `blocked`, or `needs-review`; set exactly once, when the cell is finished.

The matrix file is **APPEND-ONLY** during the pass: never rewrite, reorder, or
delete an earlier row. A cell is done when its verdict is set —
**silence is not coverage**: an endpoint without a row is an untested cell and
must be reported as such at closeout (mirrors the coverage-matrix doctrine).

### Candidate object-id generation (from recon)

- **Sequential IDs:** from the smallest ID observed on the endpoint, test `n-1`, `n`, `n+1`, plus a few strides.
- **UUIDs seen in responses** (lists, detail pages, pagination): reuse them verbatim under the other identity; for UUIDv1, try timestamp/sequence mutations on the trailing segments.
- **IDs referenced in JS/source:** scan page bundles, route tables, and embedded HTML for `/<entity>/<id>` literals and ID-templated URLs.
- **IDs from historical URLs:** the engagement's prior URLs, evidence logs, and `state/` notes.
- Bulk sweeps (ffuf `mc 200` with `fc 403,404,500`, or `arjun` for hidden parameters) may *generate* candidate IDs; every resulting cell still gets a matrix row.

### Owner baseline capture

Before any cross-identity request, capture the owner's own request/response as
the diff target for the Low-FP rule:

```bash
curl -b evidence/authz/id1.jar -s -w '%{http_code}\n' \
  'https://<scope>/api/v2/orders/100' -o evidence/authz/horiz-order-baseline.json
```

## Two-Identity Discipline

- Exactly **two in-scope identities**: `id1` (owner/baseline) and
  `id2` (challenger). Anonymous passes may supplement a pass but never
  replace the id2 rows.
- Per-identity cookie jars, **never shared or mixed**:
  `evidence/authz/id1.jar` and `evidence/authz/id2.jar`.

```bash
# id1 owns one jar end to end
curl -c evidence/authz/id1.jar -b evidence/authz/id1.jar -s -X POST \
  -H 'Content-Type: application/json' -d @evidence/authz/id1-login.json \
  'https://<scope>/login'
# id2 owns a different jar end to end
curl -c evidence/authz/id2.jar -b evidence/authz/id2.jar -s -X POST \
  -H 'Content-Type: application/json' -d @evidence/authz/id2-login.json \
  'https://<scope>/login'
```

- Bearer-token apps: the same isolation rule per header — one identity, one
  token — recorded only as `Authorization: Bearer <redacted-prefix-12>…`
  (never the full token in any artifact).
- **Never mix identities in one jar**: every request sends exactly one jar
  (or exactly one Bearer header). A request carrying id1's cookies plus
  id2's token is a protocol error — redone, not reinterpreted.
- Log which identity ran each request: set `identity` (`id1` or `id2`) in
  **every** matrix row before appending.

## Passes

### (a) HORIZONTAL — identity-2 requests identity-1's objects

For every in-scope object type (profile, order, document, message, invoice, …),
run all three verbs as `id2` against `id1`'s objects:

- **read** — `GET` id1's object id with id2's jar
- **update** — `PUT`/`PATCH` with id2's jar (non-destructive field, per RoE)
- **delete** — `DELETE` only when the object is disposable or the change is reversible (see Blocked Actions)

Capture each attempt's request spec and raw response pair to
`evidence/authz/horiz-<obj>.req` and `evidence/authz/horiz-<obj>.resp`
(`<obj>` = sanitized object key, e.g. `horiz-order`), one pair per
object type × verb; suffix (`-2`, `-3`) when an object type needs more cells.

```bash
# challenge: id2 → id1's order
printf 'PATCH /api/v2/orders/100 HTTP/1.1\nHost: <scope>\nAuthorization: Bearer <redacted-prefix-12>…\n\n{"note":"t12-challenge"}\n' \
  > evidence/authz/horiz-order.req
curl -b evidence/authz/id2.jar -s -X PATCH \
  -H 'Content-Type: application/json' -d '{"note":"t12-challenge"}' \
  -o evidence/authz/horiz-order.resp -w '%{http_code}\n' \
  'https://<scope>/api/v2/orders/100'
```

Verdict rule: diff `evidence/authz/horiz-<obj>.resp` against the owner
baseline capture — foreign data present → `confirmed`; owner-only data or a
refusal → `blocked`.

### (b) VERTICAL — low-priv identity hits admin endpoints/actions

- Enumerate the admin surface from recon: route tables, `/admin` and
  `/api/admin/*` literals, and 403 responses seen by `id2`.
- As `id2` (low-priv): `GET`/`POST` each admin endpoint and action, capturing
  req+resp pairs to `evidence/authz/vert-<obj>.req` /
  `evidence/authz/vert-<obj>.resp`.

```bash
curl -b evidence/authz/id2.jar -s -o evidence/authz/vert-admin-users.resp \
  -w '%{http_code}\n' 'https://<scope>/api/admin/users'
```

A 200 with admin-only data or actions for a low-priv identity is a vertical
finding; record it with its matrix row.

### (c) PROPERTY-LEVEL — mass assignment

Delegate to `mass-assignment.md`: property-candidate enumeration, one matrix
row per property (`property` populated, `obj_id` = `""`), safe-field control
requests, and captures at `evidence/authz/massassign-<prop>.req|.resp`.

## Low-FP Notes

- A **200 on a foreign object is NOT a finding** without proof of foreign
  data — diff the response against the owner's own baseline capture first.
- **404-vs-403 ambiguity** (stacks that hide existence) → verdict
  `needs-review`, never auto-confirmed.
- **BOLA (object-level authorization) is distinct from an authn bypass.** Say
  which class each confirmed row is: a row proves BOLA only when the requester
  is correctly authenticated but not the owner. An unauthenticated 200 is an
  authentication-bypass row — route it to `auth-bypass.md`.
- Re-sending a user's own current value is not mass-assignment proof; run the
  control request first (see `mass-assignment.md`).

## References

- OWASP WSTG v4.2 — §4.5 Testing Access Control
- OWASP ASVS 5.0 (May 2025) — V4 Access Control
- OWASP API Security Top 10 (2023) — API1 Broken Object Level Authorization

## Evidence to Save

- `state/authz-matrix.json` — the complete role × endpoint × object-id ×
  property × verb matrix (append-only during the pass).
- `evidence/authz/horiz-<obj>.req|.resp`, `vert-<obj>.req|.resp` — req/resp
  pairs per pass; `evidence/authz/horiz-<obj>-baseline.json` — owner baselines.
- `evidence/authz/id1.jar`, `evidence/authz/id2.jar` — per-identity cookie
  jars (never mixed).

## Remediation Guidance

| Control | Description |
|---------|-------------|
| **Server-side authorization checks** | Every request verifies the authenticated user owns (or is permitted to access) the target resource — never rely on client-supplied IDs alone |
| **Indirect object references** | Opaque, non-guessable reference maps (`ref=abc123` → real ID `42`, stored server-side) |
| **RBAC enforcement** | Role-based checks on every endpoint and every property; deny by default |
| **Property allow-lists** | Explicit field allow-lists per role on read/write (prevents mass assignment) |
| **Audit logging** | Log every access-control decision; alert on repeated ID guesses or privilege escalation |

## Stop Conditions
- Generic baseline — see `skills/pentest/references/shared-safety.md` §Generic Stop Conditions (pause on unexpected behavior, scope breach, or WAF/IDS trip).

## Blocked Actions
- **Do NOT** modify or delete another user's data (no PUT, PATCH, DELETE on other users' resources)
- **Do NOT** create unauthorized accounts (no POST with another user's identity)
- **Do NOT** perform privilege escalation that changes system state (e.g., creating an admin user, modifying roles)
- **Do NOT** access or exfiltrate PII/PHI beyond what is necessary to prove access control failure
- **Do NOT** chain IDOR with destructive actions (e.g., transfer funds, delete records) unless explicitly authorized and in-scope
