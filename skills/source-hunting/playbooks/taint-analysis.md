# Taint Analysis (Reachable Source) — Playbook

## Vulnerability Description

**OWASP:** N/A — whitebox (findings map to the vuln class they confirm, e.g. A03:2021 — Injection)
**CWE:** CWE-20 (Improper Input Validation)

Runs pinned semgrep (image-pinned 1.188.0; verify with `semgrep --version`)
over any reachable source — trees recovered by `leak-discovery` or otherwise
reached — to find untrusted data flowing from a source to a sink. Host-local:
the scan target is saved local source under `evidence/whitebox/`, not the
live target; no `violin_exec` receipts are needed for the scan itself.

---

## Commands

```bash
# Broad pass over reachable source (auto config)
semgrep scan --config=auto --json "$ENG_DIR/evidence/whitebox/<source-dir>" > "$ENG_DIR/evidence/whitebox/semgrep-<source>-auto.json" 2> "$ENG_DIR/evidence/whitebox/semgrep-<source>-auto.log"

# Focused pass on the OWASP Top Ten ruleset
semgrep scan --config=p/owasp-top-ten --json "$ENG_DIR/evidence/whitebox/<source-dir>" > "$ENG_DIR/evidence/whitebox/semgrep-<source>-owasp.json" 2> "$ENG_DIR/evidence/whitebox/semgrep-<source>-owasp.log"
```

- Both invocations exit 0 on completion; read the JSON `results` array.
- A hit is a code-level claim: confirm the route is reachable (not dead
  code) and, where the live target permits, obtain the runtime differential
  proof the class playbook requires before submitting a finding.

---

## Escalation (CodeQL)

When a semgrep hit needs source-to-sink path confirmation (interprocedural or
context-sensitive flow), escalate to the `codeql` skill per the orchestrator
routing table; the data-flow result returns here as evidence and is cited
through the same receipted submission path as the semgrep output.

---

## Evidence Artifacts

- `evidence/whitebox/taint.md` — one row per hit: rule ID, file:line,
  redacted snippet, source-to-sink summary, status (semgrep-only /
  codeql-confirmed / dismissed), routed queue.
- Raw JSON stays in `evidence/whitebox/`; quote decisive lines only in chat,
  never full scanner output.

---

## Low-FP Notes

- `--config=auto` includes experimental rules: manually triage each hit and
  record the dismissal reason in `taint.md`.
- Exclude vendored/third-party code and test fixtures only after recording
  the exclusion in `taint.md` — silence is not coverage.
- A hit in leaked source proves the code path exists in the leaked version;
  it is not proof the deployed build behaves identically.
