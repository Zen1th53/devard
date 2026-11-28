"""A cleanup failure must not swallow a requested worker shutdown."""
import signal
import sys

from services.sonar import __main__ as worker


def test_sigterm_during_submission_cleanup_stops_worker(monkeypatch, tmp_path):
    handlers = {}
    calls = []
    monkeypatch.setattr(sys, 'argv', ['sonar-worker', '--config', str(tmp_path / 'worker.json')])
    monkeypatch.setattr(worker.signal, 'signal', lambda sig, handler: handlers.update({sig: handler}))
    monkeypatch.setattr(worker, 'private', lambda _: {})

    def process(_):
        calls.append('submission')
        try:
            handlers[signal.SIGTERM]()
        finally:
            raise RuntimeError('completion request failed during shutdown')

    monkeypatch.setattr(worker, 'process', process)
    monkeypatch.setattr(worker.time, 'sleep', lambda _: (_ for _ in ()).throw(AssertionError('worker restarted')))
    worker.main()
    assert calls == ['submission']
