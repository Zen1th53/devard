import io
import json
from unittest.mock import patch

import pytest

from services.runner.register import register


@pytest.mark.parametrize('url',['http://prod.dev','https://user:pass@prod.dev','https://prod.dev/path','https://prod.dev?token=x'])
def test_rejects_non_origin_urls(tmp_path, url):
    with pytest.raises(ValueError):
        register(url,'secret',tmp_path/'identity.json')
    assert not (tmp_path/'identity.json').exists()


def test_writes_private_config_without_overwrite(tmp_path):
    payload={'runner':{'id':'a','name':'worker','scanners':['semgrep']},'token':'private-credential'}
    target=tmp_path/'private'/'identities.json'
    with patch('urllib.request.build_opener') as factory:
        factory.return_value.open.return_value=io.BytesIO(json.dumps(payload).encode())
        register('https://devard.test','enrollment',target)
        req=factory.return_value.open.call_args.args[0]
        assert req.headers['Authorization']=='Bearer enrollment'
        assert req.full_url=='https://devard.test/api/v1/runner-enrollment/exchange'
    assert target.stat().st_mode & 0o777 == 0o600
    assert 'private-credential' in target.read_text()
    with pytest.raises(FileExistsError):
        register('https://devard.test','another',target)
    assert 'private-credential' in target.read_text()


def test_failed_exchange_does_not_leave_empty_identity(tmp_path):
    target=tmp_path/'identity.json'
    with patch('urllib.request.build_opener') as factory:
        factory.return_value.open.side_effect=OSError('network failure')
        with pytest.raises(OSError):
            register('https://devard.test','enrollment',target)
    assert not target.exists()
