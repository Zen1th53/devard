import json

import pytest

from services.dast.deployment_probe import probe, verify_observation

DEFINITION = {
    "path": "/deployment",
    "repository": "https://gitlab.example/p/app",
    "expected_deployment_id": "qa",
    "repository_field": "repo",
    "commit_field": "sha",
    "image_field": "image",
    "deployment_id_field": "deployment",
    "challenge_field": "nonce",
}
CONFIG = {
    "origin": "https://app.example",
    "connection": {"mode": "existing"},
    "deployment_probe": DEFINITION,
    "challenge": "x" * 43,
}


class Boundary:
    def __init__(self, config):
        self.allowed_headers = set()

    def login(self):
        pass

    def fetch(self, path, headers):
        assert path == "/deployment"
        assert headers["X-ASOC-Deployment-Challenge"] == "x" * 43
        assert "cache-control" in self.allowed_headers
        return (
            200,
            [],
            json.dumps(
                {
                    "repo": DEFINITION["repository"],
                    "sha": "a" * 40,
                    "image": "sha256:" + "b" * 64,
                    "deployment": "qa",
                    "nonce": headers["X-ASOC-Deployment-Challenge"],
                }
            ).encode(),
            1,
        )


def test_real_observation_contract_requires_fresh_challenge_and_identity():
    result = probe(CONFIG, Boundary)
    assert result["challenge"] == "x" * 43 and result["commit_sha"] == "a" * 40
    expected = {**result, "id": "proof", "expires_at": result["observed_at"] + 30}
    assert verify_observation(result, expected)["id"] == "proof"
    with pytest.raises(ValueError, match="deployment_changed"):
        verify_observation({**result, "image_id": "sha256:" + "c" * 64}, expected)
    with pytest.raises(ValueError, match="deployment_expired"):
        verify_observation(result, expected, now=result["observed_at"] + 40)


def test_no_redirects_cached_nonce_or_unverified_http():
    class Cached(Boundary):
        def fetch(self, *args, **kwargs):
            status, headers, raw, ms = super().fetch(*args, **kwargs)
            data = json.loads(raw)
            data["nonce"] = "old"
            return status, headers, json.dumps(data).encode(), ms

    with pytest.raises(ValueError, match="deployment_changed"):
        probe(CONFIG, Cached)
    with pytest.raises(ValueError, match="deployment_probe_failed"):
        probe({**CONFIG, "origin": "http://app.example"}, Boundary)

    class Redirect(Boundary):
        def fetch(self, *args, **kwargs):
            return 302, [], b"", 1

    with pytest.raises(ValueError, match="deployment_probe_failed"):
        probe(CONFIG, Redirect)
