import hashlib
import hmac
import json
from unittest.mock import patch

import pytest

from integrations.gitlab import merge_hook as hook

CONFIG = {
    "target_refs": ["main"],
    "bot_user_id": 21,
    "remote_project_id": 7,
    "project_id": "00000000-0000-4000-8000-000000000001",
    "hook_key": "k" * 43,
    "permit_url": "https://appsec.example/api/v1/internal/gitlab/merge-permit",
}
ENV = {"GL_ID": "user-21", "GL_REPOSITORY": "project-7", "GL_PROTOCOL": "web"}
OLD, NEW, SOURCE = "a" * 40, "b" * 40, "c" * 40
MARKER = "APPSEC-MERGE 00000000-0000-4000-8000-000000000002 " + "n" * 43


def git(format_, sha):
    assert sha == NEW
    return OLD + " " + SOURCE if format_ == "%P" else "Merge\n\n" + MARKER + "\n"


def test_unmanaged_branch_does_not_require_service_or_execute_source():
    def never(*args):
        pytest.fail("Unmanaged update must not invoke Git or admission API")

    hook.verify(CONFIG, [f"{OLD} {NEW} refs/heads/feature/change"], {}, never)


@pytest.mark.parametrize(
    "lines,env,git_fn",
    [
        ([f"{OLD} {NEW} refs/heads/main"], {**ENV, "GL_ID": "user-1"}, git),
        ([f"{OLD} {NEW} refs/heads/main"], {**ENV, "GL_PROTOCOL": "ssh"}, git),
        ([f"{OLD} {'0' * 40} refs/heads/main"], ENV, git),
        ([f"{OLD} {NEW} refs/heads/main", f"{OLD} {NEW} refs/heads/other"], ENV, git),
        ([f"{OLD} {NEW} refs/heads/main"], ENV, lambda f, s: SOURCE),
        (
            [f"{OLD} {NEW} refs/heads/main"],
            ENV,
            lambda f, s: OLD + " " + SOURCE if f == "%P" else "No capability",
        ),
    ],
)
def test_invalid_updates_are_denied_before_network(lines, env, git_fn):
    with patch.object(
        hook.urllib.request, "build_opener", side_effect=AssertionError("No request")
    ):
        with pytest.raises(ValueError):
            hook.verify(CONFIG, lines, env, git_fn)


def test_hook_authenticates_actual_commit_and_denies_api_unavailability():
    class Response:
        status = 200

        def read(self, size):
            return b'{"allow":true}'

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

    class Opener:
        def open(self, request, timeout):
            assert request.full_url == CONFIG["permit_url"] and timeout == 8
            payload = json.loads(request.data)
            assert (
                payload["parents"] == [OLD, SOURCE]
                and payload["old_sha"] == OLD
                and payload["new_sha"] == NEW
            )
            assert (
                request.get_header("X-appsec-hook-signature")
                == hmac.new(CONFIG["hook_key"].encode(), request.data, hashlib.sha256).hexdigest()
            )
            return Response()

    with patch.object(hook.urllib.request, "build_opener", return_value=Opener()):
        hook.verify(CONFIG, [f"{OLD} {NEW} refs/heads/main"], ENV, git)
    with patch.object(hook.urllib.request, "build_opener", side_effect=OSError("Unavailable")):
        with pytest.raises(OSError):
            hook.verify(CONFIG, [f"{OLD} {NEW} refs/heads/main"], ENV, git)
