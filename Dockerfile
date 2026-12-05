FROM kalilinux/kali-rolling:latest

# Install Python 3, build dependencies, and pentest tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-venv \
    python3-pip \
    git \
    curl \
    ca-certificates \
    tini \
    dnsutils \
    jq \
    nmap \
    gobuster \
    sqlmap \
    nikto \
    hydra \
    ffuf \
    whatweb \
    wafw00f \
    exploitdb \
    nuclei \
    httpx-toolkit \
    dnsx \
    subfinder \
    wordlists \
    dirb \
    ripgrep \
    tar \
    unzip \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/python3 /usr/bin/python

# The small wordlists and DIRB packages provide candidate lists for discovery;
# the much larger SecLists archive is optional, not baked into the benchmark
# image. Playbooks must check which paths actually exist before use (#222).
#
# Kali ships ProjectDiscovery httpx as `httpx-toolkit` to avoid colliding with
# the PyPI `httpx` client. That console script lands in /opt/hermes/bin, which
# precedes /usr/bin on PATH, so a bare `httpx` silently resolved to the wrong
# tool. Expose the security tool under the name the playbooks use; the Python
# client stays reachable as `python -m httpx`.
RUN mkdir -p /root/.local/bin && ln -sf /usr/bin/httpx-toolkit /root/.local/bin/httpx

# ripgrep backs Hermes' `search_files` tool (bounded broad search) and is in the
# guard's read-only command allowlist, so it is provisioned as tooling rather
# than pulled in as a browser dependency.

# No browser runtime is provisioned here. The previous attempt added nodejs/npm
# plus a global `agent-browser` install (npm was unpinned, and the download grew
# the image from 2.56GB to 4.78GB) for a browser whose redirect/subresource
# scope is not yet enforced (#57) and which was never benchmarked. Do not
# assume browser tools are absent merely because the CLI is missing: verify
# runtime registration separately. Revisit provisioning only after #57 lands
# and the cost and tool exposure are measured.


# Install uv and pinned Hermes v0.21.5 into a Python 3.13 environment.
# The upstream project declares requires-python >=3.11,<3.14; keep the CLI
# runtime inside that supported range and install the immutable audited source.
RUN curl -LsSf https://astral.sh/uv/install.sh | sh
ENV PATH="/root/.local/bin:/root/.cargo/bin:/opt/hermes/bin:${PATH}"
ENV HOME="/root"
ARG HERMES_TAG=v2026.9.24
ARG HERMES_COMMIT=f97608f178d1ffeca59860195ab7da295f7c8e5f
RUN git clone --depth 1 --branch "$HERMES_TAG" https://github.com/NousResearch/hermes-agent.git /opt/hermes-agent \
    && test "$(git -C /opt/hermes-agent rev-parse HEAD)" = "$HERMES_COMMIT" \
    && uv venv /opt/hermes --python 3.13 \
    && uv pip install --python /opt/hermes/bin/python \
        --editable /opt/hermes-agent \
        duckduckgo-search \
        tirith \
        filelock \
        bashlex \
        netaddr \
        yarl



# Set up working directory
WORKDIR /violin

# Whitebox channel (source-hunting skill): semgrep runs from a dedicated
# pinned PyPI venv; gitleaks and trufflehog are Go binaries pinned to exact
# GitHub release versions (linux x86_64). No unpinned fallbacks: pins
# semgrep 1.188.0, gitleaks 8.30.1, trufflehog 3.100.1, and the assert step
# below fails the build if any installed tool's runtime version drifts.
ARG SEMGREP_VERSION=1.188.0
ARG GITLEAKS_VERSION=8.30.1
ARG TRUFFLEHOG_VERSION=3.100.1
RUN uv venv /opt/semgrep --python 3.13 \
    && uv pip install --python /opt/semgrep/bin/python --no-cache \
        "semgrep==${SEMGREP_VERSION}" \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" | tar -xz \
    && curl -fsSL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" | tar -xz \
    && install -m 0755 gitleaks trufflehog /usr/local/bin/ \
    && ln -sf /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && rm -f gitleaks trufflehog LICENSE README.md

# Fail the build if a pinned tool's runtime version does not match its ARG
# (same no-silent-drift discipline as the pinned Hermes release/commit above).
RUN semgrep --version | grep -qx "${SEMGREP_VERSION}" \
    && [ "$(gitleaks --version | awk '{print $3}')" = "${GITLEAKS_VERSION}" ] \
    && [ "$(trufflehog --version | awk '{print $2}')" = "${TRUFFLEHOG_VERSION}" ]

# Recon channel (recon-pipeline skill): the passive→active ProjectDiscovery
# chain, JS/secret extraction, and interactsh OOB tooling. gau, waybackurls,
# and ffuf release from their upstream repos (lc/gau, tomnomnom/waybackurls,
# ffuf/ffuf) with each repo's own asset naming, and interactsh-client ships
# from the projectdiscovery/interactsh monorepo. paramspider and LinkFinder
# are excluded: their pins could not be verified over HTTP (no release assets
# upstream / absent from PyPI). arjun and secretfinder run from a dedicated
# pinned PyPI venv; the PyPI secretfinder 0.2.1 package is a secrets-retrieval
# library (name collision with JS scanners), so playbook JS-secret extraction
# runs as a violin_exec Python snippet in that venv. The venv pins Python 3.11
# because arjun 2.2.7 resolves an old urllib3 whose six shim breaks on 3.13.
# The pinned httpx below replaces the earlier httpx-toolkit symlink so bare `httpx` resolves to the
# pinned PD binary (the PyPI httpx client stays reachable via python -m).
# No unpinned fallbacks: the assert step below fails the build if any
# installed tool's runtime version drifts.
ARG SUBFINDER_VERSION=2.17.0
ARG DNSX_VERSION=1.3.1
ARG HTTPX_VERSION=1.13.0
ARG KATANA_VERSION=1.9.0
ARG GAU_VERSION=2.2.4
ARG WAYBACKURLS_VERSION=0.1.0
ARG FFUF_VERSION=2.3.0
ARG INTERACTSH_VERSION=1.4.1
ARG ARJUN_VERSION=2.2.7
ARG SECRETFINDER_VERSION=0.2.1
RUN uv venv /opt/recon-tools --python 3.11 \
    && uv pip install --python /opt/recon-tools/bin/python --no-cache \
        "arjun==${ARJUN_VERSION}" \
        "secretfinder==${SECRETFINDER_VERSION}" \
    && curl -fsSL "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" -o subfinder.zip \
    && curl -fsSL "https://github.com/projectdiscovery/dnsx/releases/download/v${DNSX_VERSION}/dnsx_${DNSX_VERSION}_linux_amd64.zip" -o dnsx.zip \
    && curl -fsSL "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_amd64.zip" -o httpx.zip \
    && curl -fsSL "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana_${KATANA_VERSION}_linux_amd64.zip" -o katana.zip \
    && curl -fsSL "https://github.com/projectdiscovery/interactsh/releases/download/v${INTERACTSH_VERSION}/interactsh-client_${INTERACTSH_VERSION}_linux_amd64.zip" -o interactsh-client.zip \
    && curl -fsSL "https://github.com/lc/gau/releases/download/v${GAU_VERSION}/gau_${GAU_VERSION}_linux_amd64.tar.gz" | tar -xz \
    && curl -fsSL "https://github.com/tomnomnom/waybackurls/releases/download/v${WAYBACKURLS_VERSION}/waybackurls-linux-amd64-${WAYBACKURLS_VERSION}.tgz" | tar -xz \
    && curl -fsSL "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_amd64.tar.gz" | tar -xz \
    && unzip -o -q subfinder.zip \
    && unzip -o -q dnsx.zip \
    && unzip -o -q httpx.zip \
    && unzip -o -q katana.zip \
    && unzip -o -q interactsh-client.zip \
    && install -m 0755 subfinder dnsx httpx katana gau waybackurls ffuf interactsh-client /usr/local/bin/ \
    && ln -sf /usr/local/bin/httpx /root/.local/bin/httpx \
    && ln -sf /opt/recon-tools/bin/arjun /usr/local/bin/arjun \
    && rm -f subfinder dnsx httpx katana gau waybackurls ffuf interactsh-client \
        subfinder.zip dnsx.zip httpx.zip katana.zip interactsh-client.zip \
        LICENSE LICENSE.md README.md CHANGELOG.md

# Fail the build if a pinned recon tool's runtime version does not match its
# ARG. Formats were verified by executing each pinned binary: the PD tools
# print "[INF] Current Version: <v>ver" (katana lowercases "version"; dnsx and
# interactsh omit the "v"), gau needs --version, ffuf needs -V, and arjun,
# secretfinder, and waybackurls expose no version flag — the Python tools are
# asserted via package metadata in the pinned venv, and waybackurls' assert
# proves the pinned binary is the one resolving on PATH (its version is
# enforced by the release URL pin).
RUN subfinder -version | grep -q "Current Version: v${SUBFINDER_VERSION}" \
    && dnsx -version | grep -q "Current Version: ${DNSX_VERSION}" \
    && httpx -version | grep -q "Current Version: v${HTTPX_VERSION}" \
    && katana -version | grep -q "Current version: v${KATANA_VERSION}" \
    && gau --version | grep -q "gau version: ${GAU_VERSION}" \
    && waybackurls -h 2>&1 | grep -q "Usage of" \
    && ffuf -V | grep -q "ffuf version: ${FFUF_VERSION}" \
    && interactsh-client -version | grep -q "Current Version: ${INTERACTSH_VERSION}" \
    && [ "$(/opt/recon-tools/bin/python -c 'import importlib.metadata as m; print(m.version("arjun"))')" = "${ARJUN_VERSION}" ] \
    && [ "$(/opt/recon-tools/bin/python -c 'import importlib.metadata as m; print(m.version("secretfinder"))')" = "${SECRETFINDER_VERSION}" ]

# Copy pyproject.toml and lock files first for efficient caching
COPY pyproject.toml uv.lock /violin/

# Copy only the runtime surface (whitelist). Dev-only paths (tests/, docs/,
# .github/, AGENTS.md, .kilo/, .codex/) are never built into the image.
COPY distribution.yaml config.yaml SOUL.md .hermes.md /violin/
COPY README.md LICENSE CHANGELOG.md CONTRIBUTING.md SECURITY.md /violin/
COPY plugins /violin/plugins/
COPY skills /violin/skills/
COPY scripts /violin/scripts/
COPY assets /violin/assets/
COPY benchmark/run.py benchmark/engagement.py /violin/benchmark/
COPY benchmark/targets/duck-store/scope.yaml benchmark/targets/duck-store/engage.md /violin/benchmark/targets/duck-store/

# The image has no tests/ tree (whitelist above), so pytest must not be
# advertised as the workspace verify command. Hermes' project detection
# reads [tool.pytest.ini_options] from pyproject.toml and injects
# "Verify: pytest" into the agent's system prompt — a suite that cannot
# exist here, which agents chased at closeout instead of finalizing
# findings. Strip the (dev-only) pytest block from the baked copy.
RUN sed -i '/^\[tool\.pytest\.ini_options\]/,$d' /violin/pyproject.toml \
    && ! grep -q 'tool\.pytest' /violin/pyproject.toml

# Install the violin profile into Hermes per official distribution.yaml spec
RUN hermes profile install /violin --name violin -y \
    && hermes -p violin plugins disable violin_guard \
    && hermes -p violin plugins enable violin_guard --no-allow-tool-override \
    && hermes -p violin plugins doctor /root/.hermes/profiles/violin/plugins/violin_guard --ci

# Create home profile link so script paths resolve consistently under Hermes profile execution
RUN mkdir -p /root/.hermes/profiles/violin/home \
    && ln -sf /root/.hermes /root/.hermes/profiles/violin/home/.hermes

# Sync runtime dependencies only. Dev deps (pytest, ruff) are excluded so the
# agent image carries no test framework and no test suite — a pentest agent
# has no verify loop to run at closeout.
RUN uv sync --no-dev

# Ensure host engagements folder can be mounted
VOLUME ["/violin/engagements"]

# Reap orphaned subprocesses created by benchmark and guard executions.
ENTRYPOINT ["/usr/bin/tini", "--"]

# Default entrypoint
CMD ["uv", "run", "--no-dev", "python", "-m", "benchmark.run"]
