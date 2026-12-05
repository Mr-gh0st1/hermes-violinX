# Active Enumeration (Subdomain → Live Hosts → Content) — Playbook

## Vulnerability/Scope Description

**OWASP:** A05:2021 — Security Misconfiguration (surface discovery phase; no
vulnerability claim is made here)
**CWE:** CWE-200 (Exposure of Sensitive Information) — live-host inventory only
**PTES:** Intelligence Gathering / Scanning & Enumeration (active)

Active enumeration validates the passive name list with `subfinder`, probes
live hosts with `httpx` (status, title, technology), and runs low-rate `ffuf`
content discovery. Output seeds `live_hosts` in
`evidence/recon/attack-surface.json`. This playbook touches the target; every
command runs through `violin_exec` against in-scope hosts only, with the
scope/skill/hypothesis gates green.

Pinned runtime tools (image-pinned; verify with the flags below): subfinder
2.17.0 (`subfinder -version`), httpx 1.13.0 (`httpx -version`), and ffuf 2.3.0
(`ffuf -V`).

---

## Commands

```bash
# 1. subfinder 2.17.0 — active source enumeration over the in-scope domain
violin_exec(eng_dir=..., phase="RECON",
  command="subfinder -d <in-scope-domain> -all -recursive -o $ENG_DIR/evidence/recon/active/subfinder.txt",
  evidence_outputs=["evidence/recon/active/subfinder.txt"])

# 2. httpx 1.13.0 — live-host probe: status, title, tech, one request per host
#    (input = passive + subfinder union)
cat $ENG_DIR/evidence/recon/passive/subdomains.txt $ENG_DIR/evidence/recon/active/subfinder.txt | sort -u \
  | httpx -status-code -title -tech-detect -follow-redirects -silent \
  -json -o $ENG_DIR/evidence/recon/active/httpx.json
violin_exec(eng_dir=..., phase="RECON",
  command="cat $ENG_DIR/evidence/recon/passive/subdomains.txt $ENG_DIR/evidence/recon/active/subfinder.txt | sort -u | httpx -status-code -title -tech-detect -follow-redirects -silent -json -o $ENG_DIR/evidence/recon/active/httpx.json",
  evidence_outputs=["evidence/recon/active/httpx.json"])

# 3. ffuf 2.3.0 — LOW-rate content discovery per live host; wordlist resolved
#    from the image (SecLists or the bundled dirb wordlists). Rate ceiling: 20
#    requests/second (-rate 20); do not raise it without RoE approval.
violin_exec(eng_dir=..., phase="RECON",
  command="ffuf -w <resolved-wordlist> -u https://<in-scope-host>/FUZZ -rate 20 -t 20 -of json -o $ENG_DIR/evidence/recon/active/ffuf-<host>.json -mc 200,204,301,302,307,401,403",
  evidence_outputs=["evidence/recon/active/ffuf-<host>.json"])

# 4. Convert httpx.json into artifact live_hosts rows
python3 -c "import json; rows=[{'host':r.get('url','').split('//')[-1].split('/')[0], 'status':int(r.get('status_code',0)), 'tech':r.get('tech',[])} for r in map(json.loads, open('$ENG_DIR/evidence/recon/active/httpx.json'))]; json.dump(rows, open('$ENG_DIR/evidence/recon/active/live-hosts.json','w'), indent=2)"
```

Resolve the wordlist before running ffuf: try
`$SECLISTS/Discovery/Web-Content/common.txt`, then
`/usr/share/seclists/Discovery/Web-Content/common.txt`, then the image's
`/usr/share/wordlists/dirb/common.txt` (dirb is installed in the runtime
image). If none exists, build a focused list from target-derived routes and
pass that existing file explicitly. Never fuzz with an unresolved path.

---

## Evidence Artifacts

- `evidence/recon/active/subfinder.txt` — enumerated names with sources.
- `evidence/recon/active/httpx.json` + `live-hosts.json` — per-host status,
  title, and detected tech; this is the only source for the artifact's
  `live_hosts` key.
- `evidence/recon/active/ffuf-<host>.json` — content-discovery results with
  the rate ceiling recorded in the command line captured by the receipt.
- Out-of-scope discoveries are appended to `evidence/recon/out-of-scope.md`
  and never enumerated further.

---

## Low-FP Notes

- A 200 status from httpx proves reachability, not a finding; `tech` strings
  are version hints that vuln-research must confirm from banners/bodies.
- ffuf soft-404s inflate results: calibrate one known-missing path per host
  and treat matches with identical size/words as noise.
- 401/403 responses are inventory (auth-gated surface), not access-control
  findings; do not submit them without an identity-auth hypothesis.
- Keep one ffuf run per host at `-rate 20`; parallel multi-host bursts exceed
  the approved ceiling.
