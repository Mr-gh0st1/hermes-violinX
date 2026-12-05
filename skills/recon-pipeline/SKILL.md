---
name: recon-pipeline
description: "Recon-to-correlation channel: passive→active PD chain, JS/secret extraction, interactsh OOB, machine-readable attack-surface graph."
version: 1.0.0
author: Violin
license: MIT
platforms: [linux]
metadata:
  hermes:
    tags: [pentest, recon, attack-surface, subdomains, js-secrets, oob, interactsh]
    related_skills: [pentest, web-app, api-testing, identity-auth, source-hunting]
---

# Recon Pipeline (Attack-Surface Channel)

On-demand skill for the reconnaissance→correlation channel: passive discovery,
active enumeration, tech/endpoint/parameter mapping, JS/secret extraction, and
out-of-band interaction, converging on one machine-readable attack-surface
graph. The `pentest` orchestrator routes here when the work is building or
extending the attack-surface inventory (PD chain, OOB callbacks, JS-secret
extraction). Load only the matched playbook; do not eagerly load every
playbook.

## When to Use

- The engagement needs a passive (zero target contact) inventory: certificate
  transparency, passive DNS, and archive/URL corpora.
- Approved active enumeration is required: subdomain validation, live-host and
  tech detection, and low-rate content discovery.
- Routes, parameters, APIs, or JS bundles must be catalogued from live hosts or
  the passive corpus for hypothesis generation.
- A blind vulnerability class (SSRF, XXE, blind XSS) needs an OOB callback
  channel with recorded, scope-checked interactions.
- Do not use for exploitation; after the artifact yields a surface, route the
  class to its specialist skill via the correlation step in
  `skills/pentest/playbooks/vuln-research.md`.

## Workflow

1. **Passive discovery** (`playbooks/passive-discovery.md`): crt.sh JSON,
   `dnsx -silent` resolution of the certificate list, `waybackurls`, and `gau`.
   Zero target contact — every query goes to public archives and resolvers.
2. **Active enumeration** (`playbooks/active-enumeration.md`): `subfinder`,
   then `httpx` (status, title, tech) over live hosts, then low-rate `ffuf`
   content discovery on the wordlist present in the runtime image.
3. **Tech/endpoints/params** (`playbooks/tech-endpoints-params.md`): `katana`
   crawl with dedup, `arjun` GET/POST parameter discovery at low rate, and the
   passive URL corpus; classify parameters (`q`, `s`, `url`, `redirect`,
   `file`, `cmd`, `id`, `token`) into `params_by_class`.
4. **JS/secret extraction** (`playbooks/js-secret-extraction.md`): fetch JS
   from live hosts, extract endpoint and secret candidates, record
   `secret_candidates` with source file + line + kind and prefix-only redaction.
5. **OOB interaction** (`playbooks/oob-interactsh.md`): run an
   `interactsh-client` session, embed the callback URL in SSRF/XXE/XSS test
   inputs, poll the session, and record `oob.callbacks`.
6. **Assemble the artifact**: merge every phase output into
   `$ENG_DIR/evidence/recon/attack-surface.json` (see shape below) using one
   `violin_exec` Python snippet — no new core module, no core schema. The
   snippet reads the phase files already saved under
   `$ENG_DIR/evidence/recon/` and writes the artifact atomically:

   ```python
   violin_exec(eng_dir=..., phase="RECON",
       command='''python3 - <<'PY'
   import json, pathlib
   eng = pathlib.Path("evidence/recon")
   def load(name, default):
       p = eng / name
       return json.loads(p.read_text(encoding="utf-8")) if p.exists() else default
   artifact = {
       "engagement": "<engagement-name>",
       "generated_at": "<ISO-8601 UTC timestamp>",
       "subdomains": sorted(set(load("passive/subdomains.txt", []) or [])),
       "live_hosts": load("active/live-hosts.json", []),
       "endpoints": load("tech/endpoints.json", []),
       "params_by_class": load("tech/params-by-class.json", {}),
       "apis": load("tech/apis.txt", []) or [],
       "js_files": load("tech/js-files.txt", []) or [],
       "secret_candidates": load("js/secret-candidates.json", []),
       "oob": load("oob/session.json", {"session": "", "callbacks": []}),
       "sources": load("sources.json", {}),
   }
   (eng / "attack-surface.json").write_text(
       json.dumps(artifact, indent=2, sort_keys=True), encoding="utf-8")
   PY''', evidence_outputs=["evidence/recon/attack-surface.json"])
   ```

   (List inputs may be newline-per-entry text files; empty inputs produce
   empty lists/objects.)

7. **Hand off to correlation**: close the RECON task, open VULN_RESEARCH, and
   follow `## Correlation (recon → hypotheses)` in
   `skills/pentest/playbooks/vuln-research.md`, which ranks this artifact and
   emits `surface → hypothesis → first test → owning playbook` entries.

## Artifact Shape

`evidence/recon/attack-surface.json` is the single source of truth for
correlation. Keys absent from a phase's contribution are empty lists/objects:

```json
{
  "engagement": "<str>",
  "generated_at": "<str>",
  "subdomains": ["<str>"],
  "live_hosts": [{"host": "<str>", "status": 0, "tech": ["<str>"]}],
  "endpoints": [{"method": "<str>", "path": "<str>", "params": ["<str>"]}],
  "params_by_class": {"<class>": ["<param>"]},
  "apis": ["<str>"],
  "js_files": ["<str>"],
  "secret_candidates": [{"source": "<str>", "line": 0, "kind": "<str>"}],
  "oob": {"session": "<str>", "callbacks": ["<str>"]},
  "sources": {"<tool-or-source>": "<str>"}
}
```

Never replace the artifact with prose: every downstream hypothesis must cite a
surface that exists in `attack-surface.json`, and every entry must trace back
to a receipted execution saved under `$ENG_DIR/evidence/recon/`.

## Playbook Routing

| Class | Playbook |
|---|---|
| Passive discovery (crt.sh, dnsx resolution, waybackurls, gau; zero target contact) | `playbooks/passive-discovery.md` |
| Active enumeration (subfinder, httpx, low-rate ffuf) | `playbooks/active-enumeration.md` |
| Tech / endpoints / parameters (katana, arjun, passive corpus, params_by_class) | `playbooks/tech-endpoints-params.md` |
| JS and secret extraction (secret_candidates with redaction) | `playbooks/js-secret-extraction.md` |
| OOB interaction (interactsh session and callbacks) | `playbooks/oob-interactsh.md` |

## Common Pitfalls

- Run target-touching tools only through `violin_exec` (receipted execution)
  against in-scope hosts; passive-corpus tools must never contact the target.
- Pin discipline: the runtime image pins subfinder 2.17.0, dnsx 1.3.1,
  httpx 1.13.0, katana 1.9.0, gau 2.2.4, waybackurls 0.1.0, ffuf 2.3.0,
  interactsh-client 1.4.1, arjun 2.2.7, and secretfinder 0.2.1. Do not
  substitute an unpinned tool; see NOTES.md for the excluded tools.
- `params_by_class` ranks where injection-style classes live; a parameter not
  present in the artifact is not a surface until it is re-derived with a
  receipt.
- Record secret values as prefix-only in artifacts and chat; full values stay
  in raw evidence files, never in `state/`.
- An OOB callback without an in-scope origin is recorded, not auto-accepted.

## Verification Checklist

- [ ] Engagement bootstrap and scope validation succeeded.
- [ ] The matched playbook alone was loaded and bound to the PTT task.
- [ ] `evidence/recon/attack-surface.json` exists, parses, and carries every
      phase contribution (or documented empties).
- [ ] Each artifact entry traces to a receipted execution under
      `$ENG_DIR/evidence/recon/`, and secret candidates are redacted.
