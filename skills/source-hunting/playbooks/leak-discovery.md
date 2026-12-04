# Leak Discovery (Exposed Source Artifacts) — Playbook

## Vulnerability Description

**OWASP:** A05:2021 — Security Misconfiguration
**CWE:** CWE-548 (Exposure of Sensitive Information to an Unauthorised Actor)

Leaked source artifacts expose target internals: version-control metadata,
configuration files, build-time source maps, API specifications, and debug
endpoints. Each leak feeds later work: `.git`/`.svn` history and archives
route to `secret-scanning`, source maps and API specs expand route and
parameter coverage, and exposed configuration may disclose credentials that
route to `identity-auth`.

All probes below run only through `violin_exec` (receipted execution), against
in-scope URLs only, with each save path declared in the call's
`evidence_outputs` and cited when the leak is submitted. `<in-scope-host>`
is the approved host resolved via `violin_target`/`scope.yaml`; never
substitute an out-of-scope host.

---

## Baseline (run first)

A `200 OK` alone proves nothing: frameworks commonly answer every path with
their shell page. Capture a negative control before classifying any leak:

```bash
curl -s -o "$ENG_DIR/evidence/whitebox/leak-baseline-control.html" -w '%{http_code}' "https://<in-scope-host>/definitely-missing-$(date +%s)"
```

Record the control status code and body signature in
`evidence/whitebox/leak-discovery.md`. A candidate is decisive only when its
response differs from this control in content, not merely in status.

---

## Probes

### 1. `.git` (git-dumper pattern)

```bash
curl -s -i -o "$ENG_DIR/evidence/whitebox/leak-dotgit-head.txt" "https://<in-scope-host>/.git/HEAD"
curl -s -i -o "$ENG_DIR/evidence/whitebox/leak-dotgit-config.txt" "https://<in-scope-host>/.git/config"
```

- **Decisive:** `HEAD` returns `ref: refs/heads/<branch>` and `config`
  contains dotfile structure (`[core]`, `remote.origin.url`) — unlike the control.
- **Follow-up (only once both are decisive):** fetch `.git/refs/heads/*`,
  `.git/packed-refs`, and `.git/objects/pack/*.pack` the git-dumper pattern
  uses to reconstruct history; hand the reconstructed tree to
  `secret-scanning`.
- **Low-FP:** SPAs and error-handling middleware return the index page for any
  path; require dotfile-specific content plus the negative control.

### 2. `.svn`

```bash
curl -s -i -o "$ENG_DIR/evidence/whitebox/leak-svn-entries.xml" "https://<in-scope-host>/.svn/entries"
```

- **Decisive:** XML with `<wc-root>` / revision records, not the control shell.
- **Low-FP:** same 200-shell caution as `.git`.

### 3. `.env`

```bash
curl -s -i -o "$ENG_DIR/evidence/whitebox/leak-env.txt" "https://<in-scope-host>/.env"
```

- **Decisive:** 200 whose body is dotenv-shaped (`KEY=*** lines including at
  least one non-trivial key or value).
- **Low-FP:** a page merely mentioning "env" (JS bundle, docs) is not a leak.
  If credential-shaped values appear, record prefix+suffix only and route the
  saved file to `secret-scanning`.

### 4. `.DS_Store`

```bash
curl -s -o "$ENG_DIR/evidence/whitebox/leak-ds-store.bin" "https://<in-scope-host>/.DS_Store"
```

- **Decisive:** binary begins with the `Bud1` magic (hex `42 75 64 31`).
- **Low-FP:** a 200 app-shell body is a non-result.

### 5. Source maps (`*.js.map`)

```bash
curl -s -o "$ENG_DIR/evidence/whitebox/leak-pagejs.js" "https://<in-scope-host>/<js-bund
