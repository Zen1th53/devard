"""Portable upload bodies; file bytes are explicit, never paths on a runner."""

import base64
import binascii
import hashlib
import re


def encode_upload(body):
    if not isinstance(body, dict) or body.get("mode") not in {"file", "formdata"}:
        raise ValueError("Unsupported upload body")

    def binary(row):
        if not isinstance(row, dict):
            raise ValueError("Invalid upload file descriptor")
        value = row.get("x-asoc-base64")
        if not isinstance(value, str) or len(value) > 87384:
            raise ValueError(
                "Upload requires embedded x-asoc-base64; local file paths are not portable"
            )
        try:
            result = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            raise ValueError("Invalid upload base64") from None
        if len(result) > 65536:
            raise ValueError("Upload exceeds request body limit")
        return result

    if body["mode"] == "file":
        return binary(body.get("file", {})), "application/octet-stream"
    rows = body.get("formdata")
    if not isinstance(rows, list) or len(rows) > 100:
        raise ValueError("Invalid multipart fields")
    parts = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid multipart field")
        if row.get("disabled"):
            continue
        name = row.get("key")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name):
            raise ValueError("Invalid multipart field name")
        disposition = 'Content-Disposition: form-data; name="' + name + '"'
        if row.get("type", "text") == "file":
            data = binary(row)
            filename = row.get("filename", "upload.bin")
            if not isinstance(filename, str) or not re.fullmatch(
                r"[A-Za-z0-9_.-]{1,100}", filename
            ):
                raise ValueError("Invalid upload filename")
            disposition += '; filename="' + filename + '"\r\nContent-Type: application/octet-stream'
        elif row.get("type", "text") == "text":
            if not isinstance(row.get("value", ""), str):
                raise ValueError("Invalid multipart text")
            data = row.get("value", "").encode()
        else:
            raise ValueError("Unsupported multipart field type")
        parts.append(disposition.encode() + b"\r\n\r\n" + data)
    boundary = "asoc-" + hashlib.sha256(b"".join(parts)).hexdigest()
    raw = (
        b"".join(b"--" + boundary.encode() + b"\r\n" + part + b"\r\n" for part in parts)
        + b"--"
        + boundary.encode()
        + b"--\r\n"
    )
    if len(raw) > 65536:
        raise ValueError("Upload exceeds request body limit")
    return raw, "multipart/form-data; boundary=" + boundary
