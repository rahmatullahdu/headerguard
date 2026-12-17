import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from headerguard.cli import main
from headerguard.scanner import ScanError, normalize


def serve(headers, status=200):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/"


@pytest.fixture
def site():
    servers = []

    def start(headers, status=200):
        server, url = serve(headers, status)
        servers.append(server)
        return url

    yield start
    for s in servers:
        s.shutdown()


def test_json_output(site, capsys):
    url = site({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"})
    assert main([url, "--json"]) == 0
    [report] = json.loads(capsys.readouterr().out)
    assert report["status"] == 200
    assert report["max_score"] == 100
    findings = {f["header"]: f for f in report["findings"]}
    assert findings["X-Content-Type-Options"]["status"] == "pass"
    assert findings["Strict-Transport-Security"]["status"] == "fail"  # plain http


def test_text_output_and_min_grade(site, capsys):
    url = site({})
    assert main([url, "--no-color", "--min-grade", "C"]) == 1
    out = capsys.readouterr().out
    assert "Grade F" in out
    assert "Content-Security-Policy" in out


def test_error_pages_are_still_graded(site, capsys):
    url = site({"X-Content-Type-Options": "nosniff"}, status=404)
    assert main([url, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["status"] == 404


def test_unreachable_host_exits_2(capsys):
    assert main(["http://127.0.0.1:9/", "--timeout", "2"]) == 2
    assert "could not fetch" in capsys.readouterr().err


def test_normalize():
    assert normalize("example.com") == "https://example.com"
    with pytest.raises(ScanError):
        normalize("ftp://example.com")
