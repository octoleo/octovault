"""Run the release publisher against an isolated, authenticated HTTPS endpoint."""

import base64
import hashlib
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PACKAGE = "octo-test"
VERSION = "1.2.3"
SUITES = {"noble": "24.04", "resolute": "26.04"}
POOL = "/api/packages/octoleo/debian/pool"
AUTH = "Basic " + base64.b64encode(b"publisher:fixture-token").decode()


class Registry(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("Authorization"):
            self.server.authenticated_reads.append(self.path)
            self.send_error(403)
            return
        self.server.reads.append(self.path)
        data = self.server.files.get(self.path)
        if data is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_PUT(self):
        routes = {f"{POOL}/{suite}/main/upload": suite for suite in SUITES}
        suite = routes.get(self.path)
        if not suite or self.headers.get("Authorization") != AUTH:
            self.send_error(403)
            return
        self.server.uploads.append(suite)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        mode = self.server.mode.get(suite)
        path = f"{POOL}/{suite}/main/{PACKAGE}_{VERSION}_amd64.deb"
        if mode == "denied":
            self.send_error(403)
        elif path in self.server.files:
            self.send_error(409)
        else:
            # A concurrent publisher may have stored the same bytes after our GET.
            self.server.files[path] = b"wrong bytes" if mode == "corrupt" else body
            self.send_response(409 if mode == "race" else 201)
            self.end_headers()


def build_assets(root):
    assets = root / "assets"
    assets.mkdir()
    for suite, release in SUITES.items():
        stage = root / suite
        (stage / "DEBIAN").mkdir(parents=True)
        (stage / "DEBIAN/control").write_text(
            f"Package: {PACKAGE}\nVersion: {VERSION}\nArchitecture: amd64\n"
            "Maintainer: Test <ci@example.org>\nDescription: Publisher test\n"
        )
        (stage / "suite").write_text(suite)
        filename = f"{PACKAGE}_{VERSION}_ubuntu{release}_amd64.deb"
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", stage, assets / filename], check=True)
        digest = hashlib.sha256((assets / filename).read_bytes()).hexdigest()
        (assets / f"SHA256SUMS-ubuntu{release}").write_text(f"{digest}  {filename}\n")
    return assets


def run_cases(root, server, publisher, certificate):
    assets = build_assets(root)
    env = {
        "PATH": os.defpath,
        "HOME": str(root),
        "LC_ALL": "C",
        "GITHUB_REPOSITORY_OWNER": "octoleo",
        "VDM_PACKAGES_USER": "publisher",
        "VDM_PACKAGES_TOKEN": "fixture-token",
        "CURL_CA_BUNDLE": str(certificate),
        "VDM_PACKAGES_URL": f"https://127.0.0.1:{server.server_port}",
    }

    def publish(label, *, success):
        verified = root / label
        verified.mkdir()
        run = subprocess.run(["bash", publisher, PACKAGE, "v" + VERSION, assets, verified],
                             env=env, capture_output=True, text=True, timeout=120)
        if (run.returncode == 0) != success:
            raise AssertionError(f"{label}: exit {run.returncode}\n{run.stdout}\n{run.stderr}")
        if success:
            for package in assets.glob("*.deb"):
                assert (verified / package.name).read_bytes() == package.read_bytes()
        assert not server.authenticated_reads

    # Reject the whole release before touching the registry when either manifest is wrong.
    checksum = assets / "SHA256SUMS-ubuntu26.04"
    valid = checksum.read_text()
    checksum.write_text("0" * 64 + valid[64:])
    publish("invalid-checksum", success=False)
    assert not server.reads and not server.uploads
    checksum.write_text(valid)

    # Interrupt the second suite after the first succeeds.
    server.mode["resolute"] = "denied"
    publish("partial", success=False)
    assert server.uploads == ["noble", "resolute"]
    assert len(server.files) == 1

    # The first suite must be reused; a concurrent identical upload of the second is safe.
    server.mode["resolute"] = "race"
    publish("resumed", success=True)
    assert server.uploads == ["noble", "resolute", "resolute"]

    server.uploads.clear()
    publish("identical", success=True)
    assert not server.uploads

    noble = f"{POOL}/noble/main/{PACKAGE}_{VERSION}_amd64.deb"
    server.files[noble] = b"different build for the same version"
    publish("conflict", success=False)
    assert not server.uploads
    assert server.files[noble] == b"different build for the same version"

    del server.files[noble]
    server.mode["noble"] = "corrupt"
    publish("corrupt-download", success=False)
    assert server.uploads == ["noble"]


def main():
    default = Path(__file__).resolve().parents[1] / "scripts/publish-vdm-debs.sh"
    publisher = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else default
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        key, certificate = root / "key", root / "cert"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-addext",
                        "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", certificate],
                       check=True, stderr=subprocess.DEVNULL)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        with ThreadingHTTPServer(("127.0.0.1", 0), Registry) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.files, server.mode = {}, {}
            server.uploads, server.reads, server.authenticated_reads = [], [], []
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                run_cases(root, server, publisher, certificate)
            finally:
                server.shutdown()
                thread.join()
    print("VDM DEB publisher retry and verification checks passed")


if __name__ == "__main__":
    main()
