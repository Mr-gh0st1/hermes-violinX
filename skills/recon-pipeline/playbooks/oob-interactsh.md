# OOB Interaction (interactsh) — Playbook

## Vulnerability/Scope Description

**OWASP:** A10:2021 — Server-Side Request Forgery (callback channel); supports
XXE, blind XSS, and SSRF confirmation
**CWE:** CWE-918 (SSRF); CWE-611 (XXE)
**WSTG:** WSTG-INPV-19 (Testing for Server-Side Request Forgery)

Runs an out-of-band interaction session with the pinned `interactsh-client`,
embeds the generated callback URL into SSRF/XXE/XSS test inputs, polls the
session, and records `oob` (session + callbacks) in
`evidence/recon/attack-surface.json`. A callback without an in-scope origin is
recorded, never auto-accepted.

Pinned runtime tool (image-pinned; verify with the flag below):
interactsh-client 1.4.1 (`interactsh-client -version`; the binary ships from
the projectdiscovery/interactsh monorepo release).

---

## Commands

```bash
# 1. Start the OOB session in the background; JSONL interactions to evidence
violin_exec(eng_dir=..., phase="VULN_RESEARCH", background=true,
  command="interactsh-client -json -o $ENG_DIR/evidence/recon/oob-callbacks.jsonl",
  evidence_outputs=["evidence/recon/oob-callbacks.jsonl"])

# 2. Read the generated callback URL from the session output (the client
#    prints one <random>.<oast-domain> correlative URL at startup) and record
#    the session id
grep -oE "[a-z0-9]{10,}\.[a-z0-9.]*oast[a-z.]*" $ENG_DIR/evidence/recon/oob-session.log | head -1

# 3. Embed the callback URL in blind-class test inputs (examples; the owning
#    specialist playbook decides the actual probe)
violin_exec(eng_dir=..., phase="VULN_RESEARCH",
  command="curl -sS -i -o $ENG_DIR/evidence/recon/oob-ssrf-req.txt https://<in-scope-host>/fetch?url=http://<callback-url>/probe")
# XXE: <!ENTITY xxe SYSTEM "http://<callback-url>/xxe">
# blind XSS: payload carrying http://<callback-url>/xss

# 4. Poll the session: interactions land in oob-callbacks.jsonl as JSON lines
python3 -c "import json,pathlib; p=pathlib.Path('$ENG_DIR/evidence/recon/oob-callbacks.jsonl'); rows=[json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []; print(json.dumps(rows, indent=2))"

# 5. Close the session: cancel the background execution and persist the
#    session summary
violin_exec_cancel(...)
python3 -c "import json,pathlib; rows=[json.loads(l) for l in pathlib.Path('$ENG_DIR/evidence/recon/oob-callbacks.jsonl').read_text().splitlines() if l.strip()]; out={'session':'<session-id>','callbacks':sorted({(r.get('protocol','http')+' '+r.get('path','/')+' '+r.get('timestamp','')) for r in rows})}; pathlib.Path('$ENG_DIR/evidence/recon/oob/session.json').write_text(json.dumps(out,indent=2))"
```

Every interaction row from the client carries the remote address; the
in-scope check below must pass before a callback supports any hypothesis.

---

## Evidence Artifacts

- `evidence/recon/oob-callbacks.jsonl` — raw JSONL interaction stream (full
  headers/protocol data; keep under `evidence/`, never in `state/`).
- `evidence/recon/oob/session.json` — the artifact's `oob` key: session id +
  one `method path timestamp` entry per callback.
- The embedding `violin_exec` receipts (SSRF/XXE/XSS probe requests) cite the
  callback URL they used; a callback without a matching receipt is noise.

---

## Low-FP Notes

- A callback alone is not a finding: confirm the remote address that triggered
  it resolves into the in-scope range, and that a receipted in-scope request
  carried the exact callback URL. Scanners and unrelated internet traffic hit
  OOB endpoints.
- Multiple identical callbacks from one probe are one interaction; de-duplicate
  on (protocol, path) before recording.
- Record a callback from an out-of-scope origin in `session.json` with its
  origin noted, but do not auto-accept it as exploitation evidence.
- If the session ends before polling, restart the client and re-embed the new
  callback URL; stale URLs from a closed session prove nothing.
