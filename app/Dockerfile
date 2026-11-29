# syntax=docker/dockerfile:1

# ---- build: install dependencies into an isolated virtualenv ----------------
FROM python:3.13-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt \
 && /opt/venv/bin/pip uninstall -y pip

# ---- runtime: no compilers, no pip cache, non-root ---------------------------
FROM python:3.13-slim AS runtime

LABEL org.opencontainers.image.title="kubeaudit" \
      org.opencontainers.image.description="Login portal that emits signed ECS audit events" \
      org.opencontainers.image.source="https://github.com/mella7/KubeAudit" \
      org.opencontainers.image.licenses="MIT"

# HOME on /tmp: Gunicorn's control socket needs a writable home, and the
# root filesystem is read-only (/tmp is a tmpfs / emptyDir).
ENV PATH="/opt/venv/bin:$PATH" \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Pull in Debian security fixes newer than the base image, and drop pip: the
# app never installs anything at runtime, and pip's vendored libraries
# (urllib3, msgpack, ...) are the image's main source of CVEs.
# hadolint ignore=DL3005
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python3.*/ensurepip \
 && groupadd --gid 10001 kubeaudit \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin kubeaudit

COPY --from=build /opt/venv /opt/venv
WORKDIR /srv
COPY gunicorn.conf.py ./
COPY kubeaudit ./kubeaudit

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status != 200)"]

ENTRYPOINT ["gunicorn", "-c", "/srv/gunicorn.conf.py", "kubeaudit.app:create_app()"]
