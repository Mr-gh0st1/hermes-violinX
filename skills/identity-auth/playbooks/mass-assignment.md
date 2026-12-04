# Mass Assignment / Broken Property-Level Authorization — Playbook

## Classification
- **OWASP:** API Top 10 2023 API3 — Broken Object Property Level Authorization (web: A01 Broken Access Control)
- **CWE:** CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Severity:** High
- **Scope:** Unauthorized mutation of object properties (role flags, status, prices, ownership) via request payloads

Property-level authorization is about the object's *fields*, not the object
itself. Object-level cells (foreign `obj_id`) belong to
`idor-access-control.md`; this playbook appends rows to the same
`state/authz-matrix.json` with the `property` dimension populated and
`obj_id` = `""`.

## Property Candidate Enumeration

- **Response-JSON keys:** `jq 'keys'` on the object's own GET response; every deserialized key is a candidate write target.
- **HTML form fields:** every `input`, `select`, and `textarea` name on the edit screen — including values never displayed.
- **Hidden inputs:** `type="hidden"` fields and JSON state blobs embedded in the page.
- **Dotted-notation variants:** try both `user.role` and `role`, `user.is_admin` and `is_admin` — binders and serializers differ.
- **Array-index injection:** on list payloads, write at out-of-range indices (`[9999].id`, `[3].role`) to reach sibling objects.

## Matrix Rows — One per Property

One matrix row per candidate property (row shape and append-only rule:
`idor-access-control.md` §Matrix Engine):

```json
{"role": "", "endpoint": "", "method": "PUT", "obj_id": "", "property": "role", "identity": "id2", "status": 0, "expected": "", "actual": "", "verdict": "confirmed|blocked|needs-review"}
```

| property | control (own current value) | escalated | verdict |
|----------|-----------------------------|-----------|---------|
| `role` | 200, unchanged | 200, value changed | `confirmed` |
| `is_admin` | 200, unchanged | 400 rejected | `blocked` |
| `owner_id` | 200, unchanged | 200, changed | `confirmed` |

Capture each escalated attempt's proof: `evidence/authz/massassign-<prop>.req`
(request spec) and `evidence/authz/massassign-<prop>.resp` (raw response).

```bash
# CONTROL: re-send the user's own current value (id2, own object)
curl -b evidence/authz/id2.jar -s -X PUT -H 'Content-Type: application/json' \
  -d '{"email":"<id2-current-email>","role":"user"}' \
  -o evidence/authz/massassign-role-control.resp 'https://<scope>/api/v2/users/me'
# ESCALATED: add the privileged property
curl -b evidence/authz/id2.jar -s -X PUT -H 'Content-Type: application/json' \
  -d '{"email":"<id2-current-email>","role":"admin"}' \
  -o evidence/authz/massassign-role.resp -w '%{http_code}\n' \
  'https://<scope>/api/v2/users/me'
```

## Low-FP Notes

- **Control request first, always:** an idempotent safe-field re-send
  (re-submitting the user's own current value) must be captured before each
  escalated attempt; only a clean control plus a persisted privileged change
  is a `confirmed`.
- A 200 that echoes the payload without persisting it is not proof — re-read
  the object after the write and diff; persistence is the proof.
- Property-level rows are API3/BOLA rows, distinct from an authentication
  bypass; name the class in the finding prose.

## References

- OWASP API Security Top 10 (2023) — API3 Broken Object Property Level Authorization
- OWASP ASVS 5.0 (May 2025) — V4.2 Access Control for Authenticated Users, V4.3 Business Function Access Control

## Evidence to Save

- Matrix rows: `state/authz-matrix.json` (property-dimension rows).
- Per-property pairs: `evidence/authz/massassign-<prop>.req` / `evidence/authz/massassign-<prop>.resp`.
- Control captures: `evidence/authz/massassign-<prop>-control.resp`.

## Stop Conditions
- Generic baseline — see `skills/pentest/references/shared-safety.md` §Generic Stop Conditions (pause on unexpected behavior, scope breach, or WAF/IDS trip).

## Blocked Actions
- **Do NOT** leave a mutated privileged field set: revert confirmed properties to their original value (or have the owner revert) before closeout.
- **Do NOT** escalate to a role with destructive permissions and *use* it.
- **Do NOT** modify real accounts beyond the disposable test account the RoE provides.
- **Do NOT** probe properties outside the agreed scope (e.g., billing fields on a non-billing target) unless explicitly authorized.
