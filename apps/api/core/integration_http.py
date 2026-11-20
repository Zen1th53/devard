"""Operator-owned project binding with bounded authenticated, read-only HTTPS transport."""

import json
import os
import re
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests
from rest_framework.exceptions import APIException


class Unavailable(APIException):
    status_code = 503
    default_detail = "External integration configuration or verified response unavailable"


class RemoteMissing(Exception):
    pass


def project_binding(path, project):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
            info = os.fstat(file.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_size > 1024 * 1024
            ):
                raise ValueError
            bindings = json.loads(file.read(1024 * 1024 + 1))["projects"]
        value = bindings.get(str(project.id))
        if value is None:
            return None
        origin = value["origin"]
        parsed = urlsplit(origin)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or not re.fullmatch(r"(?:/[a-zA-Z0-9_-]+)*", parsed.path)
            or not origin.isascii()
            or any(c.isspace() or c == chr(92) or ord(c) < 32 for c in origin)
            or str(project.organization_id) != value["organization_id"]
            or not re.fullmatch(r"[!-~]{8,4096}", value["token"])
        ):
            raise ValueError
        ca = value.get("ca_file")
        if ca is not None and (
            not isinstance(ca, str) or not Path(ca).is_absolute() or not Path(ca).is_file()
        ):
            raise ValueError
        return value
    except FileNotFoundError:
        return None
    except (KeyError, ValueError, TypeError, OSError, AttributeError):
        raise Unavailable() from None


def read_json(config, path, params, *, limit=65536):
    try:
        with requests.Session() as session:
            session.trust_env = False
            deadline = time.monotonic() + 10
            with session.get(
                config["origin"] + path,
                params=params,
                headers={
                    "Authorization": "Bearer " + config["token"],
                    "Accept": "application/json",
                },
                timeout=(3, 5),
                stream=True,
                allow_redirects=False,
                verify=config.get("ca_file", True),
            ) as response:
                if response.status_code == 404:
                    raise RemoteMissing()
                if response.status_code != 200:
                    raise Unavailable()
                body = bytearray()
                for chunk in response.iter_content(8192):
                    body.extend(chunk)
                    if len(body) > limit or time.monotonic() > deadline:
                        raise Unavailable()
                return json.loads(body)
    except (requests.RequestException, ValueError):
        raise Unavailable() from None
