"""Unsupported host tracing must fail before unpacking bundles or executing source builds."""

from types import SimpleNamespace

import pytest

from services.codeql import swift


def test_swift_macos_27_fails_before_reading_source_or_bundle(monkeypatch, tmp_path):
    monkeypatch.setattr(swift.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(swift.platform, "mac_ver", lambda: ("27.0.1", (), "arm64"))
    monkeypatch.setattr(swift.shutil, "which", lambda _: "/usr/bin/sandbox-exec")
    with pytest.raises(ValueError, match="macOS 27 build tracing is unsupported"):
        swift.scan_swift(SimpleNamespace(), tmp_path)


def test_swift_linux_requires_macos_worker(monkeypatch):
    monkeypatch.setattr(swift.platform, "system", lambda: "Linux")
    with pytest.raises(ValueError, match="macOS CodeQL worker"):
        swift.check_host()
