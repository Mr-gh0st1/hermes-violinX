---
name: source-hunting
description: "Source-hunting whitebox channel: leak discovery, secret scanning, taint analysis, source-code search."
version: 1.0.0
author: Violin
license: MIT
platforms: [linux]
metadata:
  hermes:
    tags: [pentest, whitebox, source-hunting, leak-discovery, secrets, taint, source-maps]
    related_skills: [pentest, web-app]
---

# Source Hunting (Whitebox Channel)

On-demand skill for the source-hunting (whitebox) channel: discovering leaked
source artifacts, scanning leaked trees and archives for secrets, running taint
analysis over reachable source, and searching public code repositories for
in-scope material. The `pentest` orchestrator routes here when the candidate
source is leaked source, secrets, source maps, or git history. Load only the
matched playbook; do not eagerly load every playbook.

## When to Use

- Recon or route discovery surfaces an exposed source artifact (`.git`, `.svn`, `.env`, `.DS_Store`, source maps, API specs, debug endpoints).
- A reachable git history, archive, or build artifact needs secret scanning.
- Reachable application source needs static taint analysis or path confirmation of a data-flow.
- Public code search may reveal hardcoded subdomains, credentials, or endpoints for the in-scope organisation.
- Do not use for vulnerability-class exploitation; after a leak yields a class (e.g. SQLi in leaked SQL), route that class to its specialist skill.

## Playbook Routing

| Class | Playbook |
|---|---|
| Exposed source artifacts (`.git`, `.svn`, `.env`, `.DS_Store`, source maps, API specs, debug endpoints) | `playbooks/leak-discovery.md` |
| Secret scanning (leaked trees, archives, git history) | `playbooks/secret-scanning.md` |
| Taint analysis (semgrep) and CodeQL path confirmation | `playbooks/taint-analysis.md` |
| Public source-code search (GitHub) | `playbooks/source-code-search.md` |

## Common Pitfalls

- Run target-touching checks only through the authorized Violin execution tools (`violin_exec`), against in-scope URLs only, with save paths declared via `evidence_outputs`.
- Record only the prefix and suffix of a disclosed secret — never the full value in chat, state, or finding prose.
- A `200 OK` alone is not proof of a leak; compare against the no-file baseline before claiming exposure.
- Store redacted proof under `$ENG_DIR/evidence/whitebox/`.

## Verification Checklist

- [ ] Engagement bootstrap and scope validation succeeded.
- [ ] The matched playbook alone was loaded and bound to the PTT task.
- [ ] Evidence under `$ENG_DIR/evidence/whitebox/` captures the baseline and the decisive artifact.
