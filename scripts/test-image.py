"""Smoke-test an image or executable using fresh storage and loopback only."""
import argparse
import gzip
import http.cookiejar
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener


def docker(*args, check=True):
    result = subprocess.run(["docker", *args], check=check, text=True,
                            stdout=subprocess.PIPE, timeout=60)
    return result.stdout.strip()


class Instance:
    """Recreate the container against the same named volume after restore."""

    def __init__(self, args, directory):
        self.args = args
        self.name = "ssl-smoke-" + secrets.token_hex(8)
        self.env = dict(os.environ, INIT_PASSWORD=secrets.token_urlsafe(24),
                        INIT_FORCE_CHANGE="false", COOKIE_SECURE="auto",
                        TRUST_PROXY="false", LOG_LEVEL="warn", DATA_DIR=directory)
        self.process = None
        if args.image:
            docker("volume", "create", self.name)

    def start(self):
        if self.args.image:
            subprocess.run(
                ["docker", "run", "--detach", "--name", self.name,
                 "--publish", "127.0.0.1::8080", "--volume", self.name + ":/data",
                 "-e", "INIT_PASSWORD", "-e", "INIT_FORCE_CHANGE", self.args.image],
                check=True, env=self.env, stdout=subprocess.DEVNULL, timeout=90)
            address = docker("port", self.name, "8080/tcp")
            if not re.fullmatch(r"127\.0\.0\.1:\d+", address):
                raise RuntimeError("invalid test port")
        else:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                address = "127.0.0.1:" + str(sock.getsockname()[1])
            self.process = subprocess.Popen([self.args.binary],
                                            env=dict(self.env, LISTEN_ADDR=address))
        self.origin = "http://" + address
        self.client = build_opener(ProxyHandler({}), HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ""
        for _ in range(150):
            try:
                if self.api("/ready")["ready"]:
                    return
            except OSError:
                time.sleep(.1)
        raise RuntimeError("readiness check failed")

    def stop(self):
        if self.args.image:
            docker("stop", "--time", "15", self.name, check=False)
            docker("rm", "--force", self.name, check=False)
        elif self.process:
            self.process.terminate()
            self.process.wait(timeout=25)
            self.process = None

    def api(self, path, method="GET", data=None, mime="application/json", status=200):
        if data is not None and not isinstance(data, bytes):
            data = json.dumps(data).encode()
        req = Request(self.origin + "/api/v1" + path, data=data, method=method,
                      headers={"Content-Type": mime, "X-CSRF-Token": self.csrf})
        try:
            response = self.client.open(req, timeout=30)
        except HTTPError as error:
            if error.code != status:
                raise
            error.close()
            return
        with response:
            assert response.status == status, path
            if path == "/backup/export":
                assert "no-store" in response.headers["Cache-Control"]
                return response.read()
            result = json.load(response)
            assert result["ok"], path
            return result.get("data")

    def login(self):
        auth = self.api("/auth/login", "POST", {"password": self.env["INIT_PASSWORD"]})
        self.csrf = auth["csrf_token"]
        assert self.csrf and not auth["must_change_password"]
        assert self.api("/auth/me")["authenticated"]

    def check_assets(self):
        self.api("/health")
        with self.client.open(self.origin + "/certificates", timeout=5) as home:
            bundle = re.search(r'src="(/assets/[^"]+\.js)"', home.read().decode()).group(1)
        with self.client.open(self.origin + "/hosts", timeout=5) as home:
            host_page = home.read().decode()
            preload = re.findall(r'rel="modulepreload"[^>]+href="(/assets/[^"]+\.js)"', host_page)
            assert any("/HostsView-" in item for item in preload)
            assert len(preload) == len(set(preload))
            assert "CaddyEditor-" not in host_page and bundle in host_page
        url = self.origin + bundle
        with self.client.open(Request(url, headers={"Accept-Encoding": "gzip"}), timeout=5) as z:
            assert z.headers["Content-Encoding"] == "gzip"
            assert "immutable" in z.headers["Cache-Control"]
            data = gzip.decompress(z.read())
        with self.client.open(Request(url, headers={"Accept-Encoding": "gzip;q=0"}), timeout=5) as plain:
            assert plain.read() == data and plain.headers.get("Content-Encoding") is None

    def restore(self, backup, password, status):
        boundary = "form-" + secrets.token_hex(10)
        data = (f'--{boundary}\r\nContent-Disposition: form-data; name="password"\r\n\r\n'
                f'{password}\r\n--{boundary}\r\nContent-Disposition: form-data; name="file"; '
                'filename="test.tar.gz.age"\r\nContent-Type: application/octet-stream\r\n\r\n'
                ).encode() + backup + f"\r\n--{boundary}--\r\n".encode()
        self.api("/backup/restore", "POST", data, "multipart/form-data; boundary=" + boundary, status)

    def exercise(self):
        self.start()
        self.check_assets()
        self.login()
        self.api("/settings", "PUT", {"renew_before_days": 23})
        password = secrets.token_urlsafe(20)
        backup = self.api("/backup/export", "POST", {"password": password})
        assert backup.startswith(b"age-encryption.org/v1") and b"master.key" not in backup
        self.api("/settings", "PUT", {"renew_before_days": 17})
        self.restore(backup, password + "wrong", 400)
        assert self.api("/settings")["renew_before_days"] == 17
        self.restore(backup, password, 200)
        self.api("/auth/me", status=401)
        self.login()
        assert self.api("/settings")["renew_before_days"] == 23
        self.stop()
        self.start()
        self.login()
        assert self.api("/settings")["renew_before_days"] == 23
        assert self.api("/settings/storage")["restore_point_bytes"] > 0
        print("Ready, static assets, authenticated backup, failed restore, re-login and persistent restart passed")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--image")
    mode.add_argument("--binary")
    with tempfile.TemporaryDirectory(prefix="ssl-image-") as folder:
        instance = Instance(parser.parse_args(), folder)
        try:
            instance.exercise()
        finally:
            instance.stop()
            if instance.args.image:
                docker("volume", "rm", instance.name)


if __name__ == "__main__":
    main()
