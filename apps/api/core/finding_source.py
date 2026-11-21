"""Bounded source context for authorized finding detail responses."""

import zipfile

from scanners.adapters.semgrep.parser import ParseError

from .execution import sources_for
from .models import Observation


def context(snapshot, path, start, end, cache=None):
    key = (snapshot.id, path)
    if cache is None:
        cache = {}
    if key not in cache:
        try:
            cache[key] = sources_for(snapshot, lambda name: name == path).get(path)
        except (OSError, zipfile.BadZipFile, ParseError):
            cache[key] = None
    content = cache[key]
    if content is None or b"\x00" in content:
        return None
    lines = content.decode("utf-8", "replace").splitlines()
    secret_key = (snapshot.id, "secret_ranges", "metadata")
    if secret_key not in cache:
        cache[secret_key] = list(
            Observation.objects.filter(
                occurrence__snapshot=snapshot, provenance__scanner="gitleaks"
            ).values_list("location", flat=True)
        )
    for location in cache[secret_key]:
        if location.get("path") != path:
            continue
        secret_start, secret_end = location.get("start_line"), location.get("end_line")
        if type(secret_start) is not int or type(secret_end) is not int:
            return None
        for index in range(max(0, secret_start - 1), min(len(lines), secret_end)):
            lines[index] = "[REDACTED]"
    located = type(start) is int and start >= 1
    if not located:
        start = end = 1
    if start > len(lines):
        return None
    end = max(start, end if type(end) is int else start)
    first = max(1, start - 8)
    last = min(len(lines), end + 8)
    selected = [
        line[:1600] + (" …" if len(line) > 1600 else "") for line in lines[first - 1 : last]
    ]
    # Large generated lines must not expand the finding response without bounds.
    if sum(len(line) for line in selected) > 32000:
        return None
    return {"start_line": first, "lines": selected, "total_lines": len(lines)}
