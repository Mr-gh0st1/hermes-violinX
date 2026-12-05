# Passive Discovery (Zero Target Contact) — Playbook

## Vulnerability/Scope Description

**OWASP:** A05:2021 — Security Misconfiguration (surface discovery phase; no
vulnerability claim is made here)
**CWE:** CWE-200 (Exposure of Sensitive Information) — candidate surfaces only
**PTES:** Intelligence Gathering (passive)

Passive discovery inventories the in-scope domain's certificate transparency
log, resolved names, and archived URL corpus without sending a single packet
to the target. Output seeds `subdomains` and `sources` in
`evidence/recon/attack-surface.json`.

Pinned runtime tools (image-pinned; verify with the flags below): dnsx 1.3.1
(`dnsx -version`), waybackurls 0.1.0, and gau 2.2.4 (`gau --version`).
paramspider is not pinned — its release assets could not be verified
(NOTES.md); the passive URL corpus comes from waybackurls and gau instead.

---

## Commands

crt.sh is external research: query it with `web_search`/`web_extract` and save
the JSON via `write_file`. Do NOT call crt.sh through `violin_exec` unless the
host is in scope.

```bash
# 1. Certificate transparency (external fetch, saved to evidence)
web_extract "https://crt.sh/?q=%25.<in-scope-domain>&output=json"
# → save response as $ENG_DIR/evidence/recon/passive/crtsh.json
# then extract unique names:
python3 -c "import json,sys; names={n['common_name'] for n in json.load(open('$ENG_DIR/evidence/recon/passive/crtsh.json'))} | {w['name'] for n in json.load(open('$ENG_DIR/evidence/recon/passive/crtsh.json')) for w in n.get('name_value','').split('\n')}; print('\n'.join(sorted(names)))" > $ENG_DIR/evidence/recon/passive/crtsh-names.txt

# 2. dnsx 1.3.1 — resolve the crt.sh list silently (resolver traffic only, no
#    target web contact)
violin_exec(eng_dir=..., phase="RECON",
  command="cat $ENG_DIR/evidence/recon/passive/crtsh-names.txt | dnsx -silent -a -resp",
  evidence_outputs=["evidence/recon/passive/dnsx-resolved.txt"])

# 3. waybackurls 0.1.0 — archived URL corpus (archive.org, not the target)
violin_exec(eng_dir=..., phase="RECON",
  command="echo <in-scope-domain> | waybackurls | sort -u > $ENG_DIR/evidence/recon/passive/waybackurls.txt",
  evidence_outputs=["evidence/recon/passive/waybackurls.txt"])

# 4. gau 2.2.4 — passive URL corpus from wayback/commoncrawl/otx (external
#    archives, not the target)
violin_exec(eng_dir=..., phase="RECON",
  command="gau --threads 5 <in-scope-domain> | sort -u > $ENG_DIR/evidence/recon/passive/gau.txt",
  evidence_outputs=["evidence/recon/passive/gau.txt"])

# 5. Merge the union of names for the artifact's subdomains key
cat $ENG_DIR/evidence/recon/passive/crtsh-names.txt $ENG_DIR/evidence/recon/passive/dnsx-resolved.txt | sort -u > $ENG_DIR/evidence/recon/passive/subdomains.txt
```

Scope discipline: passive only. Every command above queries public
third-party services (DNS resolvers, archive.org, commoncrawl, otx). If a tool
version in the runtime differs from the pins above, stop and report the drift
instead of continuing with an unverified tool.

---

## Evidence Artifacts

- `evidence/recon/passive/crtsh.json` + `crtsh-names.txt` — raw and extracted
  certificate-transparency names.
- `evidence/recon/passive/dnsx-resolved.txt` — resolved host/address pairs.
- `evidence/recon/passive/waybackurls.txt`, `gau.txt` — archived URL corpora
  (feeds `tech-endpoints-params.md`).
- `evidence/recon/passive/subdomains.txt` — the union that populates the
  artifact's `subdomains` list; record each contributing tool in `sources`.

---

## Low-FP Notes

- A certificate-transparency name does not prove a live host; only the
  active-enumeration playbook may mark a host live.
- Archive URLs can be stale or deleted; they are corpus candidates, never
  evidence of a current endpoint.
- Wildcard certificates inflate the name list; record the wildcard observation
  in `sources` rather than treating every matched name as a real subdomain.
