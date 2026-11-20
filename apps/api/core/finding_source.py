"""Bounded source context for authorized finding detail responses."""

import zipfile

from scanners.adapters.semgrep.parser import ParseError

from .execution import sources_for


def context(snapshot, path, start, end, cache=None):
    if type(start) is not int or start < 1:
        return None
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
    if start > len(lines):
        return None
    end = max(start, end if type(end) is int else start)
    first = max(1, start - 5)
    last = min(len(lines), start + 40, end + 5)
    selected = lines[first - 1 : last]
    # Large generated lines must not expand the finding response without bounds.
    if sum(len(line) for line in selected) > 32000:
        return None
    return {"start_line": first, "lines": selected, "total_lines": len(lines)}
