# JS and Secret Extraction — Playbook

## Vulnerability/Scope Description

**OWASP:** A05:2021 — Security Misconfiguration; A07:2021 — Identification and
Authentication Failures
**CWE:** CWE-798 (Use of Hard-coded Credentials); CWE-542 (Exposure of
Sensitive Information through Cleanup Errors)
**WSTG:** WSTG-INFO-08 (Fingerprint Web Application Framework), WSTG-INFO-10
(Map Web Application Architecture)

Fetches JavaScript from live hosts and extracts endpoint and secret candidates,
recording `js_files` and `secret_candidates` (source file + line + kind) for
`evidence/recon/attack-surface.json`. Secret values are redacted to a prefix
in every artifact.

Pinned runtime tools (image-pinned): secretfinder 0.2.1 (PyPI venv
`/opt/recon-tools`; no console script and no `--version` flag — assert with
`/opt/recon-tools/bin/python -c "import importlib.metadata as m;
print(m.version('secretfinder'))"`). Tool-capability note: the PyPI
`secretfinder` 0.2.1 package is the buddylindsey secrets-retrieval library (a
name collision with JS secret scanners), so secret-candidate extraction below
runs as the pinned-venv Python snippet through `violin_exec` — the same
snippet discipline the artifact assembly uses. LinkFinder is not pinned:
`LinkFinder` is absent from PyPI (NOTES.md); JS endpoint extraction is covered
by the snippet's route patterns and the katana crawl.

---

## Commands

```bash
# 1. Fetch JS bundles from live hosts (in-scope only, receipted)
violin_exec(eng_dir=..., phase="RECON",
  command="curl -sS -i -o $ENG_DIR/evidence/recon/js/<host>-bundle.js https://<in-scope-host>/<js-bundle>",
  evidence_outputs=["evidence/recon/js/<host>-bundle.js"])

# 2. Extract secret candidates from the saved JS corpus (host-local over saved
#    artifacts; no new target contact) — prefix-only redaction
/opt/recon-tools/bin/python - <<'PY'
import json, pathlib, re
PATTERNS = {
    "aws_access_key": r"AKIA[0-9A-Z]{16}",
    "google_api_key": r"AIza[0-9A-Za-z_-]{35}",
    "slack_token": r"xox[abprs]-[0-9A-Za-z-]{10,}",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}",
    "bearer_token": r"[Bb]earer\s+[A-Za-z0-9._-]{20,}",
    "generic_secret": r"(?i)(api[_-]?key|secret|password|token|passwd)[\"' ]*[:=][\"' ]*[A-Za-z0-9._+/=-]{16,}",
}
rows, js = [], []
root = pathlib.Path("evidence/recon/js")
for p in sorted(root.glob("*.js")) if root.exists() else []:
    js.append(str(p))
    for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        for kind, pat in PATTERNS.items():
            m = re.search(pat, line)
            if m:
                value = m.group(0)
                prefix = value[:8] if len(value) > 12 else ""
                rows.append({
                    "source": f"{p}:{n}",
                    "line": n,
                    "kind": kind,
                    "prefix": prefix,
                    "evidence_excerpt": line.strip()[:120].replace(value, "<REDACTED>"),
                })
                break
pathlib.Path("evidence/recon/js/secret-candidates.json").write_text(
    json.dumps(rows, indent=2), encoding="utf-8")
pathlib.Path("evidence/recon/tech/js-files.txt").write_text(
    "\n".join(js) + "\n", encoding="utf-8")
PY
```

The snippet runs through `violin_exec` in the engagement cwd (confined), with
`evidence/recon/js/secret-candidates.json` and `evidence/recon/tech/js-files.txt`
declared in `evidence_outputs`.

---

## Evidence Artifacts

- `evidence/recon/js/<host>-bundle.js` — raw fetched bundles (receipted via
  the fetching `violin_exec` call's `evidence_outputs`).
- `evidence/recon/js/secret-candidates.json` — one row per candidate:
  `source` (file:line), `line`, `kind`, 8-character `prefix`, and an excerpt
  with the value redacted. This is the only feed for the artifact's
  `secret_candidates` key.
- `evidence/recon/tech/js-files.txt` — the JS corpus list for the artifact's
  `js_files` key.
- Full secret values, if present, remain ONLY inside the raw bundle files
  under `evidence/recon/js/`; never copy them into `state/`, chat, or finding
  prose.

---

## Low-FP Notes

- Provider-documentation example keys (`AKIAIOSFODNN7EXAMPLE`,
  `AIzaSyEXAMPLE...`), placeholders (`changeme`, `test`, `xxxx`), and
  tutorial values are low-confidence: mark `kind` normally but flag the row as
  example-like in the excerpt.
- A `generic_secret` regex hit without identifier context is weak; keep the
  row but require adjacent-keyword confirmation before a hypothesis.
- One value repeated across mirrored bundles is one candidate, not many:
  de-duplicate on the prefix before recording.
- Secret candidates are candidates, not findings: route them to
  `source-hunting` (secret-scanning) or `identity-auth` for verification
  through the correlation step; never submit directly from this phase.
