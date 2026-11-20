import json

import pytest
from core import jira
from core.models import AuditEvent
from core.tracker_models import JiraIssueLink
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.integration.test_triage import finding as finding

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def setup(finding, monkeypatch, tmp_path):
    f, analyst, _, viewer = finding
    config = {
        "origin": "https://tickets.example/jira",
        "organization_id": str(f.project.organization_id),
        "project_number": "300",
        "project_key": "SEC",
        "issue_type_id": "2",
        "token": "fixture-token",
    }
    file = tmp_path / "jira.json"
    file.write_text(json.dumps({"projects": {str(f.project_id): config}}))
    file.chmod(0o600)
    monkeypatch.setenv("APPSEC_JIRA_CONFIG", str(file))
    client = APIClient()
    client.force_authenticate(analyst)
    return f, viewer, client, "/api/v1/findings/" + str(f.id) + "/jira", file


def remote(key="SEC-4", status="Open"):
    return {
        "key": key,
        "id": "567",
        "fields": {"project": {"id": "300", "key": "SEC"}, "status": {"name": status}},
    }


def test_create_form_link_and_refresh(setup, monkeypatch):
    f, viewer, client, path, _ = setup
    data = client.get(path).json()
    assert data["create_url"].startswith("https://tickets.example/jira/secure/CreateIssueDetails!")
    assert str(f.id) in data["create_url"] and f.title not in data["create_url"]
    assert "fixture-token" not in json.dumps(data)
    values = remote()
    monkeypatch.setattr(jira, "read_issue", lambda cfg, key: values)
    assert client.post(path, {"key": "SEC-4"}, format="json").status_code == 200
    values["fields"]["status"]["name"] = "Done"
    assert client.post(path, {"key": "SEC-4"}, format="json").json()["status"] == "Done"
    assert JiraIssueLink.objects.count() == 1
    assert set(
        AuditEvent.objects.filter(action__startswith="jira.").values_list("action", flat=True)
    ) == {"jira.linked", "jira.synced"}
    client.force_authenticate(viewer)
    data = client.get(path).json()
    assert data["issue"]["url"] == "https://tickets.example/jira/browse/SEC-4"
    assert not data["can_manage"]
    assert client.post(path, {"key": "SEC-4"}, format="json").status_code == 403
    f.refresh_from_db()
    assert f.status == "open"


def test_reject_foreign_changed_or_malformed_issue(setup, monkeypatch):
    f, _, client, path, _ = setup
    calls = []
    item = remote()

    def request(cfg, key):
        calls.append(key)
        return item

    monkeypatch.setattr(jira, "read_issue", request)
    for key in ("OTHER-1", "../api/2/me", "https://jira.example/SEC-4"):
        assert client.post(path, {"key": key}, format="json").status_code == 400
    assert calls == []
    item["fields"]["project"]["id"] = "301"
    assert client.post(path, {"key": "SEC-4"}, format="json").status_code == 503
    assert not JiraIssueLink.objects.exists()
    item = remote()
    assert client.post(path, {"key": "SEC-4"}, format="json").status_code == 200
    item["id"] = "568"
    assert client.post(path, {"key": "SEC-4"}, format="json").status_code == 409
    assert JiraIssueLink.objects.get().issue_number == "567"


def test_disabled_binding_and_insecure_file(setup):
    _, _, client, path, file = setup
    file.chmod(0o644)
    assert client.get(path).status_code == 503
    file.unlink()
    assert client.get(path).json() == {
        "configured": False,
        "can_manage": False,
        "project_key": None,
        "create_url": None,
        "issue": None,
    }
    assert client.post(path, {"key": "SEC-1"}, format="json").status_code == 503


def test_actual_https_issue_get_private_ca_and_redirect_denied(setup, tmp_path):
    import ssl
    from datetime import UTC, datetime, timedelta
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from ipaddress import ip_address
    from threading import Thread

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    f, _, client, endpoint, cfg_path = setup
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Jira test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path / "cert.pem"
    priv = tmp_path / "key.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    priv.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, self.headers.get("Authorization")))
            if self.path.endswith("/SEC-5?fields=project%2Cstatus"):
                self.send_response(302)
                self.send_header("Location", "/forbidden")
            else:
                self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(remote()).encode())

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pem, priv)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cfg = json.loads(cfg_path.read_text())
            binding = cfg["projects"][str(f.project_id)]
            binding["origin"] = f"https://127.0.0.1:{server.server_port}/jira"
            cfg_path.write_text(json.dumps(cfg))
            assert client.post(endpoint, {"key": "SEC-4"}, format="json").status_code == 503
            binding["ca_file"] = str(pem)
            cfg_path.write_text(json.dumps(cfg))
            assert client.post(endpoint, {"key": "SEC-4"}, format="json").status_code == 200
            assert client.post(endpoint, {"key": "SEC-5"}, format="json").status_code == 503
            assert calls == [
                ("/jira/rest/api/2/issue/SEC-4?fields=project%2Cstatus", "Bearer fixture-token"),
                ("/jira/rest/api/2/issue/SEC-5?fields=project%2Cstatus", "Bearer fixture-token"),
            ]
        finally:
            server.shutdown()
            thread.join(2)
