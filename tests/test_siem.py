import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from mustql.cli import main
from mustql.siem import (
    crowdstrike_hec_url,
    normalize_findings,
    render_events,
    to_cef,
    to_hec,
    to_leef,
    to_ocsf,
)


SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "vulnerable"

FINDINGS = [
    {
        "RuleId": "mustql/remote-to-eval",
        "RuleName": "Remote input reaches eval",
        "Severity": "error",
        "Message": "Remote input flows to eval.",
        "File": "app.py",
        "Line": 10,
        "Function": "search",
        "Path": "request.args.get -> q -> eval",
    }
]


def test_cef_and_leef_and_ocsf():
    event = normalize_findings(FINDINGS, repo="demo", pack="security", scan_id="scan-1")[0]
    cef = to_cef(event)
    leef = to_leef(event)
    ocsf = to_ocsf(event)
    assert cef.startswith("CEF:0|MustQL|MustQL|")
    assert "mustql/remote-to-eval" in cef
    assert "filePath=app.py" in cef
    assert leef.startswith("LEEF:2.0|MustQL|MustQL|")
    assert ocsf["class_uid"] == 2004
    assert ocsf["finding_info"]["title"] == "Remote input reaches eval"


def test_hec_payload_for_crowdstrike():
    event = normalize_findings(FINDINGS, repo="demo", pack="security", scan_id="scan-1")[0]
    hec = to_hec(event)
    assert hec["sourcetype"] == "mustql:finding"
    assert hec["source"] == "mustql"
    assert hec["event"]["rule_id"] == "mustql/remote-to-eval"
    assert hec["event"]["file"] == "app.py"
    assert "RuleId" not in hec["event"]
    rendered = render_events([event], "hec")
    row = json.loads(rendered)
    assert row["event"]["rule_id"] == "mustql/remote-to-eval"


def test_crowdstrike_url_normalization():
    assert (
        crowdstrike_hec_url("https://abc123.ingest.us-1.crowdstrike.com")
        == "https://abc123.ingest.us-1.crowdstrike.com/services/collector"
    )
    assert (
        crowdstrike_hec_url("https://abc123.ingest.us-1.crowdstrike.com/services/collector/raw")
        == "https://abc123.ingest.us-1.crowdstrike.com/services/collector/raw"
    )


def test_ndjson_render():
    events = normalize_findings(FINDINGS, repo="demo")
    text = render_events(events, "ndjson")
    row = json.loads(text)
    assert row["rule_id"] == "mustql/remote-to-eval"
    assert row["file"] == "app.py"


def test_scan_cef_and_file_send(tmp_path, capsys):
    db = tmp_path / "mustql.db"
    out = tmp_path / "findings.cef"
    assert main(["extract", str(SAMPLE), "--db", str(db)]) == 0
    code = main(["scan", "--db", str(db), "--format", "cef", "--out", str(out)])
    assert code == 1
    text = out.read_text(encoding="utf-8")
    assert "CEF:0|MustQL|MustQL|" in text
    sent = tmp_path / "copy.ndjson"
    json_path = tmp_path / "findings.json"
    assert main(["scan", "--db", str(db), "--format", "json", "--out", str(json_path)]) == 1
    assert main(["send", "--input", str(json_path), "--to", "file", "--out", str(sent), "--format", "ndjson"]) == 0
    assert "mustql/remote-to-eval" in sent.read_text(encoding="utf-8")


class _Handler(BaseHTTPRequestHandler):
    body = b""
    headers = {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _Handler.body = self.rfile.read(length)
        _Handler.headers = {key: value for key, value in self.headers.items()}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"text":"Success","code":0}')

    def log_message(self, format, *args):
        return


def test_webhook_send():
    events = normalize_findings(FINDINGS, repo="demo")
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        from mustql.siem import send_events

        url = f"http://127.0.0.1:{server.server_address[1]}/ingest"
        result = send_events(events, "webhook", url=url)
        assert result["count"] == 1
        payload = json.loads(_Handler.body.decode("utf-8"))
        assert payload[0]["rule_id"] == "mustql/remote-to-eval"
    finally:
        server.shutdown()


def test_crowdstrike_hec_send():
    events = normalize_findings(FINDINGS, repo="demo")
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        from mustql.siem import send_events

        os.environ["MUSTQL_CROWDSTRIKE_HEC_TOKEN"] = "test-token"
        url = f"http://127.0.0.1:{server.server_address[1]}"
        result = send_events(events, "crowdstrike", url=url)
        assert result["count"] == 1
        assert result["url"].endswith("/services/collector")
        payload = json.loads(_Handler.body.decode("utf-8"))
        assert payload["sourcetype"] == "mustql:finding"
        assert payload["event"]["rule_id"] == "mustql/remote-to-eval"
        assert _Handler.headers.get("Authorization") == "Bearer test-token"
    finally:
        os.environ.pop("MUSTQL_CROWDSTRIKE_HEC_TOKEN", None)
        server.shutdown()


def test_syslog_udp_send():
    events = normalize_findings(FINDINGS, repo="demo")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(2)
    port = sock.getsockname()[1]
    try:
        from mustql.siem import send_events

        os.environ["MUSTQL_SYSLOG_HOST"] = "127.0.0.1"
        os.environ["MUSTQL_SYSLOG_PORT"] = str(port)
        os.environ["MUSTQL_SYSLOG_PROTO"] = "udp"
        send_events(events, "syslog")
        data, _ = sock.recvfrom(65535)
        text = data.decode("utf-8")
        assert "CEF:0|MustQL|MustQL|" in text
        assert "mustql/remote-to-eval" in text
    finally:
        sock.close()
        os.environ.pop("MUSTQL_SYSLOG_HOST", None)
        os.environ.pop("MUSTQL_SYSLOG_PORT", None)
        os.environ.pop("MUSTQL_SYSLOG_PROTO", None)
