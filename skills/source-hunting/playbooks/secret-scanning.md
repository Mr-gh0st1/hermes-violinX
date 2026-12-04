# Secret Scanning (Leaked Artifacts) — Playbook

## Vulnerability Description

**OWASP:** A05:2021 — Security Misconfiguration; A07:2021 — Identification and Authentication Failures
**CWE:** CWE-798 (Use of Hard-coded Credentials)

Scans receipt-authenticated artifacts saved under `evidence/whitebox/` by
`leak-discovery` (git history, archives, `.env` files, source trees) for
hard-coded credentials, API keys, and tokens. Host-local: the target-touching
download already ran through `violin_exec`; scanners run over the saved local
artifacts. Pinned runtime tools: trufflehog 3.100.1 and gitleaks 8.30.1
(image-pinned; verify with `trufflehog --version` / `gitleaks --version`).

---

## Commands

```bash
# Object discovery for leaked archives (host-local unpack)
unzip -l "$ENG_DIR/evidence/whitebox/<archive>" > "$ENG_DIR/evidence/whitebox/<archive>-inventory.txt"
unzip -o "$ENG_DIR/evidence/whitebox/<archive>" -d "$ENG_DIR/evidence/whitebox/<artifact-dir>"

# trufflehog: filesystem scan, JSON
trufflehog filesystem "$ENG_DIR/evidence/whitebox/<artifact-dir>" --json > "$ENG_DIR/evidence/whitebox/trufflehog-<artifact>.json" 2> "$ENG_DIR/evidence/whitebox/trufflehog-<artifact>.log"

# trufflehog: full git history of a reconstructed repository (uri required)
trufflehog git "file://$ENG_DIR/evidence/whitebox/<artifact-dir>" --json > "$ENG_DIR/evidence/whitebox/trufflehog-git-<artifact>.json" 2> "$ENG_DIR/evidence/whitebox/trufflehog-git-<artifact>.log"

# gitleaks: directory scan without git semantics, JSON report
gitleaks detect --no-git --source "$ENG_DIR/evidence/whitebox/<artifact-dir>" -f json > "$ENG_DIR/evidence/whitebox/gitleaks-<artifact>.json" 2> "$ENG_DIR/evidence/whitebox/gitleaks-<artifact>.log"
```

- trufflehog exits 0 either way — read the JSON, not the exit code.
- gitleaks exits 1 when leaks are found; exit 1 is a hit, not a failure.
- Bound large history scans with trufflehog `--since-commit` / `--branch` /
  `--max-depth`; record the bound used in `secrets.md`.

---

## Evidence Artifacts

- `evidence/whitebox/secrets.md` — one row per unique secret: detector,
  source file, redacted value (first 4 + last 4 characters only, e.g.
  `sk-a1b…9Yz`; under 8 characters: no characters, type only), status
  (verified / unverified), routed queue.
- Raw JSON and logs stay in `evidence/whitebox/` (they may contain full
  values — never copy values into `state/`, chat, or finding prose).
- Route: verified credentials → `identity-auth`; endpoints/subdomains →
  coverage matrix + `source-code-search`; one finding per unique secret.

---

## Low-FP Notes

- Unverified detector hits are candidates, not findings; promote only on
  verification or a decisive manual re-probe.
- Provider-doc example keys (`AKIAIOSFODNN7EXAMPLE`), placeholders
  (`changeme`, `xxxx`), and the same value repeated across mirrored
  directories: mark as low-confidence or de-duplicate — one value = one finding.
- Entropy-only matches without an identifier context are weak; record the
  detector ID before dismissing a hit.
