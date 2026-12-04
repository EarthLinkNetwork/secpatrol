# secscan runtime image (SDD §9, ADR-0002).
#
# Pinning rules enforced here:
#   - base image pinned by @sha256 digest (never a bare tag);
#   - every GitHub-release binary verified with `sha256sum -c checksums.txt`;
#   - pip tools installed from the hash-locked requirements.lock.txt
#     (`pip install --require-hashes`; regenerate with `pip-compile --generate-hashes`);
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
ARG NUCLEI_VERSION=3.4.10
ARG SUPERCRONIC_VERSION=0.2.51
ARG NUCLEI_TEMPLATES_VERSION=10.5.1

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
    curl -fsSL -o "nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"; \
    curl -fsSL -o "supercronic-linux-amd64" \
      "https://github.com/aptible/supercronic/releases/download/v${SUPERCRONIC_VERSION}/supercronic-linux-amd64"; \
    curl -fsSL -o "nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.zip" \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.zip"; \
    sha256sum -c checksums.txt; \
    mkdir -p /out/bin; \
    tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" gitleaks; mv gitleaks /out/bin/; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" trivy; mv trivy /out/bin/; \
    unzip -o "nuclei_${NUCLEI_VERSION}_linux_amd64.zip" nuclei; mv nuclei /out/bin/; \
    mv supercronic-linux-amd64 /out/bin/supercronic; \
    chmod 0755 /out/bin/*; \
    unzip -q "nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.zip"; \
    mv "nuclei-templates-${NUCLEI_TEMPLATES_VERSION}" /out/nuclei-templates

# ---------------------------------------------------------------------------
# Stage 2: build the TypeScript CLI from committed sources + lockfile.
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:9f0dde62d10e7ff7a310ecaebd66225f6b46c17e6cb778449a77b05d3541bea2 AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci
COPY src ./src
RUN npm run build && npm prune --omit=dev

# ---------------------------------------------------------------------------
# Stage 3: minimal non-root runtime.
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:9f0dde62d10e7ff7a310ecaebd66225f6b46c17e6cb778449a77b05d3541bea2 AS runtime

# Python-packaged scanners (ADR-0002 §4): hash-locked lockfile, installed into a venv.
# requirements.lock.txt pins every package (incl. transitive deps) with sha256 hashes;
# --require-hashes makes pip refuse anything not in the lockfile or with a wrong hash.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pip python3-venv git \
 && rm -rf /var/lib/apt/lists/*
COPY docker/requirements.lock.txt /tmp/requirements.lock.txt
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock.txt \
 && rm -f /tmp/requirements.lock.txt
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
 && mkdir -p /state /scan-out /trivy-cache /external-store \
 && chown -R 10001:10001 /state /scan-out /trivy-cache /external-store
USER 10001:10001
# One image serves several compose services (secscan runs once and exits; scheduler, dashboard and
# admin stay up), so a single image-wide probe would mark the one-shot runs unhealthy. The admin
# declares its own healthcheck in docker/compose.yaml instead (a compose healthcheck overrides this).
HEALTHCHECK NONE

ENV SECSCAN_STATE_DIR=/state
WORKDIR /app
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["--help"]
