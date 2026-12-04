# Source-Code Search (Public Repositories) — Playbook

## Vulnerability Description

**OWASP:** N/A — whitebox (external research channel; findings feed the vuln-class queues they touch)
**CWE:** CWE-200 (Exposure of Sensitive Information to an Unauthorised Actor)

Public GitHub code search for hard-coded subdomains, credentials, and
endpoints of the in-scope organisation. Search only — do not clone
organisation repositories into the engagement. This channel is host-local
plus public web: no target touch, so no `violin_exec` receipts are needed;
the recorded queries and result URLs are the evidence.

---

## Queries

Run each query through the `web` toolset (browser / web search) and capture
the results page:

```text
org:<in-scope-org> "<in-scope-domain>"
org:<in-scope-org> "api_key" OR "api_token" OR "password" OR "secret"
org:<in-scope-org> "<in-scope-subdomain>"
org:<in-scope-org> "BEGIN RSA PRIVATE KEY" OR "BEGIN OPENSSH PRIVATE KEY"
org:<in-scope-org> path:config OR extension:env
```

- `<in-scope-org>` is the GitHub organisation approved in scope; when
  unknown, enumerate it from the organisation/domain record first and note
  how it was established.
- Record each hit: repository, file path (public URL), commit, and matched
  line (redacted per the `secret-scanning` rule when secret-shaped).

---

## Evidence Artifacts

- `evidence/whitebox/source-search.md` — query table (query, timestamp,
  result count), hit table (repo, path, commit, verdict), and routing record.
- Route: endpoints/subdomains → coverage matrix (RECON obligations);
  credentials → `secret-scanning` redaction; role-check code → `identity-auth`
  queue; injection sinks → `web-app` queue.

---

## Low-FP Notes

- Public code mirrored from the live app proves the code exists, not that it
  is deployed: do not claim a deployed vulnerability from a mirror without
  runtime confirmation.
- Vendor documentation snippets, README examples, and framework boilerplate
  are not organisation secrets or endpoints.
- One finding per distinct exposure — do not bundle N repositories into a
  single submission.
- If a full clone later becomes required for taint analysis, that is an
  escalation decision: record the approval basis in `source-search.md`
  before cloning.
