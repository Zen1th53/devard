import json
from datetime import timedelta
from unittest.mock import Mock, patch

import pytest
from core.models import ExternalIdentity, PasswordLoginWindow
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from infra.production.configure import bootstrap_admin

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def local_auth(settings):
    settings.AUTH_MODE = 'local'
    settings.OIDC_ISSUER = ''
    settings.PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']


def test_password_login_and_optional_sso(settings):
    get_user_model().objects.create_user(username='admin', password='correct-password')
    client = APIClient()
    data = client.get('/api/v1/session').data
    assert data['auth_mode'] == 'local' and not data['oidc_enabled']
    response = client.post('/api/v1/session/login', {'username':'admin','password':'correct-password'}, format='json')
    assert response.status_code == 200, response.data
    assert client.session['auth_source'] == 'local'
    settings.OIDC_ISSUER = 'https://sso.company.test/realms/staff'
    assert client.get('/api/v1/session').data['oidc_enabled']
    other = APIClient()
    assert other.post('/api/v1/session/login', {'username':'admin','password':'correct-password'}, format='json').status_code == 200


def test_shared_retry_budget_and_expiration():
    get_user_model().objects.create_user(username='admin', password='correct-password')
    for _ in range(10):
        assert APIClient().post('/api/v1/session/login', {'username':'admin','password':'wrong'}, format='json').status_code == 403
    denied = APIClient().post('/api/v1/session/login', {'username':'admin','password':'correct-password'}, format='json')
    assert denied.status_code == 429 and int(denied['Retry-After']) > 0
    PasswordLoginWindow.objects.update(started_at=timezone.now()-timedelta(minutes=6))
    assert APIClient().post('/api/v1/session/login', {'username':'admin','password':'correct-password'}, format='json').status_code == 200


def test_password_login_still_requires_csrf_and_respects_oidc_only(settings):
    get_user_model().objects.create_user(username='admin', password='correct-password')
    payload = {'username':'admin','password':'correct-password'}
    assert APIClient(enforce_csrf_checks=True).post('/api/v1/session/login',payload,format='json').status_code == 403
    settings.AUTH_MODE = 'oidc'
    assert APIClient().post('/api/v1/session/login',payload,format='json').status_code == 403


def test_bootstrap_admin_password_and_idempotence(settings):
    from infra.production.initialize import provision
    settings.PASSWORD_HASHERS = ['django.contrib.auth.hashers.PBKDF2PasswordHasher']
    admin, password = bootstrap_admin({'admin_username':'first-admin'})
    path = Mock()
    path.read_text.return_value = json.dumps(admin)
    with patch('infra.production.initialize.Path',return_value=path), patch('boto3.client'):
        provision()
        user = get_user_model().objects.get(username='first-admin')
        assert user.is_superuser and user.check_password(password)
        assert not ExternalIdentity.objects.exists()
        user.set_password('replacement-long-password')
        user.save()
        provision()
        user.refresh_from_db()
        assert user.check_password('replacement-long-password')


def test_change_password_keeps_current_session_revokes_others_and_preserves_roles():
    user = get_user_model().objects.create_user(username='local-user', password='old-password', is_superuser=True)
    current, other = APIClient(), APIClient()
    for client in (current, other):
        assert client.post('/api/v1/session/login', {'username':'local-user','password':'old-password'}, format='json').status_code == 200
    assert current.get('/api/v1/me').data['can_change_password']
    bad = current.post('/api/v1/me/password', {'current_password':'wrong','new_password':'A-completely-new-passphrase-79'},format='json')
    assert bad.status_code == 403
    response = current.post('/api/v1/me/password', {'current_password':'old-password','new_password':'A-completely-new-passphrase-79'},format='json')
    assert response.status_code == 200, response.data
    user.refresh_from_db()
    assert user.check_password('A-completely-new-passphrase-79') and user.is_superuser
    assert current.get('/api/v1/session').data['authenticated']
    assert not other.get('/api/v1/session').data['authenticated']


def test_sso_account_cannot_create_local_password():
    user = get_user_model().objects.create_user(username='sso-only', password=None)
    client = APIClient()
    client.force_authenticate(user)
    assert not client.get('/api/v1/me').data['can_change_password']
    assert client.post('/api/v1/me/password', {'current_password':'x','new_password':'A-completely-new-passphrase-79'},format='json').status_code == 403
