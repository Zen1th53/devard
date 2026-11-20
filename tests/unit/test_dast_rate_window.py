import pytest

from services.dast import runtime


def test_new_engine_phase_drains_full_previous_window_not_just_inverse_rps(monkeypatch):
    clock = {"now": 0.0}
    sleeps = []
    checks = []
    monkeypatch.setattr(runtime.time, "monotonic", lambda: clock["now"])

    def sleep(value):
        assert 0 < value <= 0.1000001
        clock["now"] += value
        sleeps.append(value)

    monkeypatch.setattr(runtime.time, "sleep", sleep)
    window = runtime.QuiescentWindow()
    window.wait(lambda: checks.append(True))
    assert not sleeps
    window.finished()
    clock["now"] = 0.25
    window.wait(lambda: checks.append(True))
    assert clock["now"] >= 1.0 and sum(sleeps) == pytest.approx(0.75)
    # A fast identity process gets its own complete quiet window before main CONT.
    window.finished()
    clock["now"] += 0.05
    window.wait(lambda: checks.append(True))
    assert clock["now"] >= 2.0 and checks


def test_revoked_admission_during_quiet_window_aborts_before_new_process(monkeypatch):
    monkeypatch.setattr(runtime.time, "monotonic", lambda: 0.0)
    window = runtime.QuiescentWindow()
    window.finished()

    def denied():
        raise runtime.BoundaryError("capability revoked")

    with pytest.raises(runtime.BoundaryError, match="capability revoked"):
        window.wait(denied)
