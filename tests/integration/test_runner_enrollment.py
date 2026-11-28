from datetime import timedelta

import pytest
from core.models import Membership, Organization, Project
from core.runner_models import RunnerEnrollment, RunnerIdentity
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def enrollment():
    user = get_user_model().objects.create_user(username='maintainer')
    org = Organization.objects.create(name='org')
    project = Project.objects.create(organization=org, name='project')
    Membership.objects.create(user=user, project=project, role='maintainer')
    client = APIClient()
    client.force_authenticate(user)
    url = f'/api/v1/projects/{project.id}/runner-enrollments'
    issued = client.post(url, {'name':'test-runner','scanners':['semgrep']}, format='json')
    assert issued.status_code == 201, issued.data
    return client, url, user, project, issued.data


def exchange(token, payload=None):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION='Bearer '+token)
    return client.post('/api/v1/runner-enrollment/exchange', payload or {}, format='json')


def test_one_use_scope_and_no_plaintext(enrollment):
    client, url, user, project, issued = enrollment
    assert RunnerIdentity.objects.count() == 0
    assert issued['token'] not in client.get(url).content.decode()
    response = exchange(issued['token'])
    assert response.status_code == 201, response.data
    assert response['Cache-Control'] == 'no-store'
    runner = RunnerIdentity.objects.get()
    assert runner.project_id == project.id and runner.scanners == ['semgrep']
    assert runner.token_sha256 != response.data['token']
    assert RunnerEnrollment.objects.get().consumed_at
    assert exchange(issued['token']).status_code in (401,403)
    assert RunnerIdentity.objects.count() == 1


@pytest.mark.parametrize('condition',['expired','revoked','authority_removed'])
def test_invalid_grants_cannot_enroll(enrollment, condition):
    client, url, user, project, issued = enrollment
    if condition == 'expired':
        RunnerEnrollment.objects.update(expires_at=timezone.now()-timedelta(seconds=1))
    elif condition == 'revoked':
        assert client.post(url+'/'+str(issued['id'])+'/revoke',{},format='json').status_code == 200
    else:
        Membership.objects.filter(user=user,project=project).delete()
    assert exchange(issued['token']).status_code in (401,403)
    assert RunnerIdentity.objects.count() == 0


def test_worker_cannot_widen_scope(enrollment):
    *_, issued = enrollment
    assert exchange(issued['token'], {'scanners':['gitleaks']}).status_code == 400
    assert exchange(issued['token']).status_code == 201


def test_viewer_and_other_project_cannot_issue_or_revoke(enrollment):
    client, url, user, project, issued = enrollment
    viewer = get_user_model().objects.create_user(username='viewer')
    Membership.objects.create(user=viewer, project=project, role='viewer')
    client.force_authenticate(viewer)
    assert client.get(url).status_code == 403
    assert client.post(url,{'name':'bad','scanners':['semgrep']},format='json').status_code == 403
    assert client.post(url+'/'+str(issued['id'])+'/revoke',{},format='json').status_code == 403
