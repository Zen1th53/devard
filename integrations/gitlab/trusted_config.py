"""Generate a self-contained trusted GitLab CI file. No checkout or project-owned client."""

import argparse
import base64
import json
import re
import shlex
import uuid
from pathlib import Path
from urllib.parse import urlsplit


def configuration(project_id, api_url, image, local_http=False):
    uuid.UUID(str(project_id))
    parsed = urlsplit(api_url)
    local = local_http and parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "::1"}
    if (
        (parsed.scheme != "https" and not local)
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("HTTPS API origin required; explicit loopback HTTP is local-only")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}", image):
        raise ValueError("Trusted CI runtime must use an immutable image digest")
    code = Path(__file__).with_name("appsec_gate.py").read_bytes()
    constants = {
        "APPSEC_API_URL": api_url,
        "APPSEC_PROJECT_ID": str(project_id),
        "APPSEC_CI_TIMEOUT": "1200",
        "APPSEC_CI_LOCAL_HTTP": "1" if local_http else "0",
    }
    runner = (
        "import base64,os;os.environ.update("
        + repr(constants)
        + ");exec(compile(base64.b64decode("
        + repr(base64.b64encode(code).decode())
        + '),"<trusted-appsec-client>","exec"))'
    )
    return {
        "workflow": {
            "rules": [
                {
                    "if": '$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_EVENT_TYPE == "detached"'
                },
                {
                    "if": '$CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_TAG && $CI_COMMIT_REF_PROTECTED == "true"'
                },
                {"if": '$CI_PIPELINE_SOURCE == "push" && $CI_OPEN_MERGE_REQUESTS', "when": "never"},
                {
                    "if": '$CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true"'
                },
                {"when": "never"},
            ]
        },
        "appsec_gate": {
            "stage": "test",
            "image": image,
            "tags": ["appsec-local"],
            "timeout": "25 minutes",
            "allow_failure": False,
            "variables": {"GIT_STRATEGY": "none"},
            "id_tokens": {"APPSEC_OIDC_TOKEN": {"aud": "urn:appsec:ci:" + str(project_id)}},
            "script": ["python3 -I -c " + shlex.quote(runner)],
            "artifacts": {"when": "always", "paths": ["appsec-gate.json"], "expire_in": "7 days"},
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--local-http", action="store_true")
    args = parser.parse_args()
    print(
        json.dumps(configuration(args.project, args.api_url, args.image, args.local_http), indent=2)
    )
