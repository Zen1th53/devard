import base64

import pytest

from services.dast.request_bodies import encode_upload


def test_multipart_preserves_binary_and_repeated_fields():
    raw, kind = encode_upload(
        {
            "mode": "formdata",
            "formdata": [
                {"key": "tag", "value": "one"},
                {"key": "tag", "value": "two"},
                {
                    "key": "file",
                    "type": "file",
                    "filename": "demo.bin",
                    "x-asoc-base64": base64.b64encode(b"\x00\xff").decode(),
                },
            ],
        }
    )
    assert kind.startswith("multipart/form-data; boundary=asoc-")
    assert raw.count(b'name="tag"') == 2
    assert b"\x00\xff\r\n" in raw


@pytest.mark.parametrize(
    "body",
    [
        {"mode": "file", "file": {"src": "/etc/passwd"}},
        {"mode": "file", "file": None},
        {"mode": "file", "file": {"x-asoc-base64": "!"}},
        {"mode": "formdata", "formdata": [{"key": "bad\r\n", "value": "x"}]},
    ],
)
def test_invalid_or_nonportable_upload_rejected(body):
    with pytest.raises(ValueError):
        encode_upload(body)


def test_workflow_sends_exact_binary_bytes():
    from services.dast.workflow import compile_workflow, execute

    body = {"mode": "file", "file": {"x-asoc-base64": "AP8="}}
    spec = {
        "paths": {"/upload": {"post": {}}},
        "x-asoc-workflow": {
            "version": 1,
            "steps": [
                {"method": "POST", "path": "/upload", "body_encoding": "upload", "body": body}
            ],
        },
    }

    class Boundary:
        def identity(self):
            pass

        def fetch(self, target, method, headers, data):
            assert target == "/upload" and method == "POST"
            assert data == b"\x00\xff"
            assert headers["Content-Type"] == "application/octet-stream"
            return 201, [], b"{}", None

    result = execute(compile_workflow(spec), {}, Boundary())
    assert result[0]["outcome"] == "passed"
    assert "AP8=" not in str(result)


def test_postman_upload_compiles_into_executable_workflow():
    from core.postman import SCHEMAS, convert

    from services.dast.workflow import compile_workflow

    collection = {
        "info": {"schema": sorted(SCHEMAS)[0]},
        "item": [
            {
                "name": "Upload",
                "request": {
                    "method": "POST",
                    "url": "https://example.test/upload",
                    "body": {"mode": "file", "file": {"x-asoc-base64": "AP8="}},
                },
            }
        ],
    }
    result = convert(collection, {}, "https://example.test")
    assert result["x-asoc-postman-skipped"] == 0
    operations = compile_workflow(result)
    assert operations[0]["workflow"]["body_encoding"] == "upload"
