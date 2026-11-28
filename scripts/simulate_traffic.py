#!/usr/bin/env python3
"""Generate a realistic mix of audit events against a running KubeAudit.

Standard library only, so it runs inside the app image or on any host:

    TARGET=http://localhost:8080 DEMO_ADMIN_PASSWORD=... DEMO_VIEWER_PASSWORD=... \\
        python3 scripts/simulate_traffic.py

Actors use addresses from the documentation ranges (RFC 5737) and send them
as X-Forwarded-For. The app only honours that header when
KUBEAUDIT_TRUSTED_PROXIES > 0, which the compose demo enables for this script.
"""

from __future__ import annotations

import http.cookiejar
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TARGET = os.environ.get("TARGET", "http://localhost:8080").rstrip("/")
ADMIN_PW = os.environ.get("DEMO_ADMIN_PASSWORD", "")
VIEWER_PW = os.environ.get("DEMO_VIEWER_PASSWORD", "")
CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


class Actor:
    def __init__(self, name: str, ip: str, agent: str):
        self.name, self.ip, self.agent = name, ip, agent
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            _NoRedirect(),
        )

    def _req(self, method: str, path: str, data: dict | None = None) -> tuple[int, str]:
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(TARGET + path, data=body, method=method)  # noqa: S310
        req.add_header("X-Forwarded-For", self.ip)
        req.add_header("User-Agent", self.agent)
        try:
            with self.opener.open(req, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode(errors="replace")

    def get(self, path: str) -> int:
        status, _ = self._req("GET", path)
        print(f"  {self.name:<9} GET  {path:<22} -> {status}")
        return status

    def login(self, username: str, password: str) -> int:
        _, page = self._req("GET", "/login")
        token = CSRF.search(page)
        data = {"username": username, "password": password, "csrf_token": token.group(1) if token else ""}
        status, _ = self._req("POST", "/login", data)
        print(f"  {self.name:<9} POST /login as {username:<10} -> {status}")
        return status

    def logout(self) -> int:
        _, page = self._req("GET", "/dashboard")
        token = CSRF.search(page)
        status, _ = self._req("POST", "/logout", {"csrf_token": token.group(1) if token else ""})
        print(f"  {self.name:<9} POST /logout                -> {status}")
        return status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def wait_for_app() -> None:
    for _ in range(60):
        try:
            with urllib.request.urlopen(TARGET + "/healthz", timeout=2):  # noqa: S310
                return
        except OSError:
            time.sleep(2)
    sys.exit(f"{TARGET} did not become healthy")


def main() -> int:
    if not ADMIN_PW or not VIEWER_PW:
        sys.exit("set DEMO_ADMIN_PASSWORD and DEMO_VIEWER_PASSWORD")
    wait_for_app()
    browser = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"

    print("1. an administrator does her job")
    admin = Actor("admin", "198.51.100.10", browser)
    admin.get("/")
    admin.login("admin", ADMIN_PW)
    admin.get("/dashboard")
    admin.get("/admin/events")
    admin.logout()

    print("2. a viewer pokes at a page they are not allowed to see")
    bob = Actor("bob", "198.51.100.23", browser)
    bob.login("bob", VIEWER_PW)
    bob.get("/dashboard")
    bob.get("/admin/events")
    bob.logout()

    print("3. a scanner looks for common files")
    scanner = Actor("scanner", "203.0.113.66", "Mozilla/5.0 zgrab/0.x")
    for path in ("/.env", "/wp-login.php", "/.git/config", "/actuator/env", "/admin"):
        scanner.get(path)

    print("4. a credential-stuffing burst against the admin account")
    attacker = Actor("attacker", "203.0.113.99", "python-requests/2.32")
    for guess in ("admin", "password", "123456", "letmein", "Winter2026!", "qwerty", "admin123"):
        attacker.login("admin", guess)

    print("5. the real admin is now locked out too (account lock, not just the IP)")
    Actor("admin", "198.51.100.10", browser).login("admin", ADMIN_PW)

    print("6. something breaks")
    Actor("monitor", "198.51.100.5", "kube-probe/1.36").get("/demo/error")

    print("done - open Kibana and filter on event.action")
    return 0


if __name__ == "__main__":
    sys.exit(main())
