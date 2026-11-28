"""Gunicorn settings. Values can be overridden with GUNICORN_* env vars."""

import os

bind = os.environ.get("GUNICORN_BIND", "0.0.0.0:8080")
workers = int(os.environ.get("GUNICORN_WORKERS", "2"))
threads = int(os.environ.get("GUNICORN_THREADS", "4"))
worker_class = "gthread"
timeout = 30
graceful_timeout = 20
keepalive = 5
# Gunicorn's own access log is off: the app writes richer, signed access events.
accesslog = None
errorlog = "-"
loglevel = os.environ.get("GUNICORN_LOGLEVEL", "warning")
# No /tmp writes on a read-only root filesystem.
worker_tmp_dir = "/dev/shm"  # noqa: S108 - tmpfs, needed with a read-only root
forwarded_allow_ips = os.environ.get("GUNICORN_FORWARDED_ALLOW_IPS", "127.0.0.1")
