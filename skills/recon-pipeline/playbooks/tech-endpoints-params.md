# Tech, Endpoints, and Parameters — Playbook

## Vulnerability/Scope Description

**OWASP:** A05:2021 — Security Misconfiguration (surface mapping phase; no
vulnerability claim is made here)
**CWE:** CWE-200 (Exposure of Sensitive Information) — route/parameter
inventory only
**WSTG:** WSTG-INFO-05 (Enumerate Infrastructure and Application Admin
Interfaces)

Maps the live application surface: `katana` crawls and dedups routes, `arjun`
discovers hidden GET/POST parameters at low rate, and the passive URL corpus
(waybackurls/gau) contributes archived parameters. Parameters are classified
into `params_by_class` (`q`, `s`, `url`, `redirect`, `file`, `cmd`, `id`,
`token`) so VULN_RESEARCH can rank injection-style targets. Output seeds
`endpoints`, `params_by_class`, and `apis` in
`evidence/recon/attack-surface.json`.

Pinned runtime tools (image-pinned; verify with the flags below): katana 1.9.0
(`katana -version`) and arjun 2.2.7 (PyPI venv
`/opt/recon-tools`; no `--version` flag — assert with
`/opt/recon-tools/bin/python -c "import importlib.metadata as m;
print(m.version('arjun'))"`). paramspider is not pinned — no verifiable
release asset exists upstream (NOTES.md); its passive-corpus role is covered
by the waybackurls/gau corpora already saved by `passive-discovery.md`.

---

## Commands

```bash
mkdir -p $ENG_DIR/evidence/recon/tech

# 1. katana 1.9.0 — crawl live hosts, dedup, JSON lines
violin_exec(eng_dir=..., phase="RECON",
  command="katana -u https://<in-scope-host> -d 3 -kf all -jc -silent -o $ENG_DIR/evidence/recon/tech/katana.jsonl",
  evidence_outputs=["evidence/recon/tech/katana.jsonl"])

# 2. arjun 2.2.7 — GET and POST parameter discovery, low rate
#    (--rate-limit 5; the default wordlist ships inside the tool)
violin_exec(eng_dir=..., phase="RECON",
  command="/opt/recon-tools/bin/arjun -u https://<in-scope-host>/<path> -m GET --rate-limit 5 --stable -o $ENG_DIR/evidence/recon/tech/arjun-get.json",
  evidence_outputs=["evidence/recon/tech/arjun-get.json"])
violin_exec(eng_dir=..., phase="RECON",
  command="/opt/recon-tools/bin/arjun -u https://<in-scope-host>/<path> -m POST --rate-limit 5 --stable -o $ENG_DIR/evidence/recon/tech/arjun-post.json",
  evidence_outputs=["evidence/recon/tech/arjun-post.json"])

# 3. Classify corpus parameters and reduce the crawl — host-local over files
#    already saved (passive corpus = waybackurls/gau output; no target contact)
python3 - <<'PY'
import json, pathlib, re
from urllib.parse import urlparse, parse_qsl
root = pathlib.Path("evidence/recon")
corpus = []
for f in ("passive/waybackurls.txt", "passive/gau.txt"):
    p = root / f
    if p.exists():
        corpus += p.read_text(encoding="utf-8").splitlines()
CLASSES = ("q", "s", "url", "redirect", "file", "cmd", "id", "token")
params = sorted({m.group(1) for u in corpus if "?" in u
                 for m in re.finditer(r"[?&]([A-Za-z0-9_.-]+)=", u.split("?", 1)[1])})
classes = {c: [p for p in params if p.lower() == c
               or (c in p.lower() and len(p) <= len(c) + 4)] for c in CLASSES}
(root / "tech/params-by-class.json").write_text(
    json.dumps(classes, indent=2, sort_keys=True), encoding="utf-8")
rows, apis, p = [], [], root / "tech/katana.jsonl"
if p.exists():
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        u = urlparse(r.get("request") or r.get("endpoint") or "")
        if not u.path:
            continue
        rows.append({"method": r.get("method", "GET"), "path": u.path,
                     "params": [k for k, _ in parse_qsl(u.query)]})
        if u.path.startswith(("/api", "/v", "/graphql")):
            apis.append(u.path)
(root / "tech/endpoints.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
(root / "tech/apis.txt").write_text("\n".join(sorted(set(apis))) + "\n", encoding="utf-8")
PY
```

---

## Evidence Artifacts

- `evidence/recon/tech/katana.jsonl` — crawled route inventory (dedup on).
- `evidence/recon/tech/arjun-get.json` / `arjun-post.json` — discovered
  parameters per method and path.
- `evidence/recon/tech/params-by-class.json` — the classified parameter map
  that populates the artifact's `params_by_class` key.
- `evidence/recon/tech/endpoints.json` and `tech/apis.txt` — route/method/param
  rows and API roots for the artifact's `endpoints` and `apis` keys.

---

## Low-FP Notes

- katana with `-kf all` includes JS-origin forms; dedupe before recording, and
  treat client-side-only routes (`/#/...`) as routes, not reachable endpoints.
- arjun parameters that only echo in responses are candidates; confirm the
  parameter is reflected/consumed before promoting a hypothesis.
- Archived (wayback/gau) parameters may be stale: record them as corpus-sourced
  and require a live confirmation before any test.
- `params_by_class` class names are fixed (`q`, `s`, `url`, `redirect`,
  `file`, `cmd`, `id`, `token`); unmatched parameters stay unclassified rather
  than being forced into a class.
