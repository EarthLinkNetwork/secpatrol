# secscan runtime image (SDD §9, ADR-0002).
#
# Pinning rules enforced here:
#   - base image pinned by @sha256 digest (never a bare tag);
#   - every GitHub-release binary verified with `sha256sum -c checksums.txt`;
#   - pip tools installed from the hash-locked requirements.lock.txt
#     (`pip install --require-hashes`; regenerate with `pip-compile --generate-hashes`);
#   - every npm ci / pip install runs through the pinned safe-chain binary (checksums.txt) in a
#     build stage, npm with --ignore-scripts; safe-chain never reaches the runtime stage;
#   - nuclei templates baked in at a pinned, checksum-verified release
#     (no runtime auto-update: nuclei always runs with -duc);
#   - final stage runs as a non-root user (uid/gid 10001), scan targets mounted :ro.
#
# Build:  docker build -f docker/Dockerfile -t secscan:0.1.0 .
# (build context is the repo root so the Node sources and package-lock are available.)

# ---------------------------------------------------------------------------
# Stage 1: fetch + checksum-verify the pinned scanner binaries.
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:9f0dde62d10e7ff7a310ecaebd66225f6b46c17e6cb778449a77b05d3541bea2 AS tools

ARG GITLEAKS_VERSION=8.24.3
ARG TRIVY_VERSION=0.76.1
ARG OSV_SCANNER_VERSION=2.7.1
ARG NUCLEI_VERSION=3.4.10
ARG SUPERCRONIC_VERSION=0.2.51
ARG NUCLEI_TEMPLATES_VERSION=10.5.1
# safe-chain (Aikido) wraps every npm/pip install of the build stages (spec 2026-12-09 §A). It is a
# build-time tool only: it goes to /out/safe-chain (not /out/bin) and never reaches the runtime stage.
ARG SAFE_CHAIN_VERSION=1.5.30

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates unzip \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/tools
COPY docker/checksums.txt ./checksums.txt

# Download each pinned release, then verify ALL of them against checksums.txt.
# `sha256sum -c` exits non-zero (failing the build) on any mismatch or missing file.
RUN set -eux; \
    curl -fsSL -o "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    curl -fsSL -o "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
    curl -fsSL -o "osv-scanner_linux_amd64" \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64"; \
    curl -fsSL -o "nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"; \
    curl -fsSL -o "supercronic-linux-amd64" \
      "https://github.com/aptible/supercronic/releases/download/v${SUPERCRONIC_VERSION}/supercronic-linux-amd64"; \
    curl -fsSL -o "nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.zip" \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.zip"; \
    curl -fsSL -o "safe-chain-linuxstatic-x64" \
      "https://github.com/AikidoSec/safe-chain/releases/download/${SAFE_CHAIN_VERSION}/safe-chain-linuxstatic-x64"; \
    sha256sum -c checksums.txt; \
    mkdir -p /out/safe-chain; \
    install -m 0755 safe-chain-linuxstatic-x64 /out/safe-chain/safe-chain; \
    mkdir -p /out/bin; \
    tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" gitleaks; mv gitleaks /out/bin/; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" trivy; mv trivy /out/bin/; \
    unzip -o "nuclei_${NUCLEI_VERSION}_linux_amd64.zip" nuclei; mv nuclei /out/bin/; \
    mv supercronic-linux-amd64 /out/bin/supercronic; \
    mv osv-scanner_linux_amd64 /out/bin/osv-scanner; \
    chmod 0755 /out/bin/*; \
    unzip -q "nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.zip"; \
    mv "nuclei-templates-${NUCLEI_TEMPLATES_VERSION}" /out/nuclei-templates

# ---------------------------------------------------------------------------
# Stage 2: build the TypeScript CLI from committed sources + lockfile.
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:9f0dde62d10e7ff7a310ecaebd66225f6b46c17e6cb778449a77b05d3541bea2 AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
COPY --from=tools /out/safe-chain/safe-chain /opt/safe-chain/safe-chain
# Every package npm fetches goes through safe-chain (malware feed + minimum age), and no install
# script runs (--ignore-scripts). The verify fails the build if safe-chain is not in the way.
# Up to 3 tries 10s apart absorb a transient registry failure (502, timeout); a malware block stops
# every try the same way, so the build still fails on it.
RUN set -eux; \
    /opt/safe-chain/safe-chain npm safe-chain-verify; \
    for attempt in 1 2 3; do \
      /opt/safe-chain/safe-chain npm ci --ignore-scripts --no-audit --no-fund && break; \
      if [ "$attempt" = 3 ]; then exit 1; fi; \
      echo "install failed (attempt $attempt of 3), retrying in 10s" >&2; \
      sleep 10; \
    done
COPY src ./src
RUN npm run build && npm prune --omit=dev

# ---------------------------------------------------------------------------
# Stage 3: the Python-packaged scanners' venv (ADR-0002 §4), built here so safe-chain stays out of
# the runtime stage. requirements.lock.txt pins every package (incl. transitive deps) with sha256
# hashes; --require-hashes makes pip refuse anything not in the lockfile or with a wrong hash.
# Same base digest as the runtime, so /opt/venv's python3 is the runtime's python3 (checked there).
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:9f0dde62d10e7ff7a310ecaebd66225f6b46c17e6cb778449a77b05d3541bea2 AS pyvenv
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*
COPY --from=tools /out/safe-chain/safe-chain /opt/safe-chain/safe-chain
COPY docker/requirements.lock.txt /tmp/requirements.lock.txt
# Up to 3 tries like the npm ci above ("from versions: none", 502, timeout are transient).
RUN set -eux; \
    python3 -m venv /opt/venv; \
    PATH="/opt/venv/bin:$PATH" /opt/safe-chain/safe-chain pip safe-chain-verify; \
    for attempt in 1 2 3; do \
      PATH="/opt/venv/bin:$PATH" /opt/safe-chain/safe-chain pip install --no-cache-dir --require-hashes --only-binary ':all:' --no-deps -r /tmp/requirements.lock.txt && break; \
      if [ "$attempt" = 3 ]; then exit 1; fi; \
      echo "install failed (attempt $attempt of 3), retrying in 10s" >&2; \
      sleep 10; \
    done

# ---------------------------------------------------------------------------
# Stage 4: minimal non-root runtime (no safe-chain, no ~/.safe-chain, no ~/.aikido).
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:9f0dde62d10e7ff7a310ecaebd66225f6b46c17e6cb778449a77b05d3541bea2 AS runtime

# python3 runs the venv built in the pyvenv stage; it must be the very version that built it.
# ca-certificates is named here: it used to come in only as a dependency of python3-pip (semgrep, git and
# the scanners' https need it).
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=pyvenv /opt/venv /opt/venv
RUN set -eux; \
    built="$(sed -n 's/^version *= *//p' /opt/venv/pyvenv.cfg)"; \
    here="$(python3 -c 'import platform; print(platform.python_version())')"; \
    test -n "$built"; \
    test "$built" = "$here"; \
    /opt/venv/bin/python -c 'import sys'
ENV PATH="/opt/venv/bin:/usr/local/bin:${PATH}"

# Pinned scanner binaries + checksum-verified nuclei templates from stage 1.
COPY --from=tools /out/bin/ /usr/local/bin/
COPY --from=tools /out/nuclei-templates /opt/nuclei-templates
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates

# Built CLI + production node_modules from stage 2.
WORKDIR /app
COPY --from=build /app/dist ./dist
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
RUN ln -s /app/dist/cli.js /usr/local/bin/secscan && chmod 0755 /app/dist/cli.js

# Non-root user (uid/gid 10001). State dir is writable; scan targets are mounted :ro.
RUN groupadd -g 10001 secscan \
 && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin secscan \
 && mkdir -p /state /scan-out /trivy-cache /osv-cache /external-store \
 && chown -R 10001:10001 /state /scan-out /trivy-cache /osv-cache /external-store
USER 10001:10001
# One image serves several compose services (secscan runs once and exits; scheduler, dashboard and
# admin stay up), so a single image-wide probe would mark the one-shot runs unhealthy. The admin
# declares its own healthcheck in docker/compose.yaml instead (a compose healthcheck overrides this).
HEALTHCHECK NONE

ENV SECSCAN_STATE_DIR=/state
# osv-scanner's offline DBs (one zip per ecosystem the lockfiles use; npm+PyPI about 250 MB), kept out of
# the scanner's scratch HOME so they are not downloaded again on every run (compose mounts a volume here).
ENV OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-cache
WORKDIR /app
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["--help"]
