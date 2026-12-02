# Sentinel-Linux 2.0 — production image (CIS Docker Benchmark aligned).
#
# - Multi-stage: the toolchain (uv) never reaches the runtime image.
# - Base and tool images pinned by tag *and* digest: a tag can be re-pointed,
#   a digest cannot. Literal FROM lines (no ARG) so Dependabot can update them.
# - The project is installed into the venv as a regular, non-editable package,
#   so the runtime image needs no source tree and no PYTHONPATH.
# - Non-root user, no shell login, read-only-root-filesystem friendly.
# - The server is PID 1 (`exec`), so `docker stop`'s SIGTERM reaches uvicorn and
#   the pipeline drains its queue and flushes buffered events before exit.

FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS builder

COPY --from=uv /uv /bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /build

# Dependencies first, so source edits do not invalidate this layer.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-editable

COPY README.md LICENSE ./
COPY src/ src/
RUN uv sync --frozen --no-dev --no-editable

# ---------------------------------------------------------------------------

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# The pinned base predates Bookworm's PAM, zstd and zlib security updates.
# Use a dated, signed archive so rebuilding this digest selects the same fixes.
RUN --mount=type=tmpfs,target=/etc/apt/sources.list.d \
    --mount=type=tmpfs,target=/var/lib/apt/lists \
    echo 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] https://snapshot.debian.org/archive/debian-security/20261202T000000Z/ bookworm-security main' > /etc/apt/sources.list.d/security.list \
 && apt-get -o Acquire::Retries=3 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -y --only-upgrade --no-install-recommends \
      libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g

LABEL org.opencontainers.image.title="Sentinel-Linux" \
      org.opencontainers.image.description="Host-based intrusion detection for Linux: collectors, ATT&CK-mapped YAML rules, hardened alerting and API." \
      org.opencontainers.image.source="https://github.com/RichSsa24/Sentinel_Linux2.0" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH" \
    SENTINEL_ENV=production \
    SENTINEL_LOG_FORMAT=json

# A fixed uid/gid far above the ids hosts hand out (system accounts count
# down from 999, login users up from 1000). The collectors see the host
# through /host, so sharing a uid with a host account (999 is often
# systemd-coredump or a database user) would grant this process that
# account's access to its own files and /proc/<pid> entries.
RUN groupadd --system --gid 10001 sentinel \
 && useradd --system --uid 10001 --gid sentinel --no-create-home \
      --shell /usr/sbin/nologin sentinel

WORKDIR /app

COPY --from=builder --chown=root:root /build/.venv /app/.venv
COPY --chown=root:root alembic.ini ./
COPY --chown=root:root migrations/ migrations/
COPY --chown=root:root rules/ rules/

# Code and rules are root-owned and read-only to the service account: a
# compromised process cannot rewrite its own detections.
USER sentinel:sentinel

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=4).status != 200)"]

# Apply migrations, then *replace* the shell with the server (PID 1).
CMD ["sh", "-c", "python -m alembic upgrade head && exec python -m sentinel serve --host 0.0.0.0 --port 8000"]
