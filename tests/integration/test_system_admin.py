import pytest
from core.authorization import accessible_projects, effective_access
from core.models import (
    ExternalIdentity,
    Organization,
    OrganizationMembership,
    Project,
    SystemAuditEvent,
)
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db


def client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def actors():
    admin = get_user_model().objects.create_user(username="system-admin", is_superuser=True)
    owner = get_user_model().objects.create_user(username="org-owner")
    org = Organization.objects.create(name="Organization")
    OrganizationMembership.objects.create(organization=org, user=owner, role="owner")
    project = Project.objects.create(organization=org, name="Existing project")
    return admin, owner, org, project


def test_global_permissions_apply_to_existing_future_and_foreign_projects(actors):
    admin, owner, org, project = actors
    assert client(admin).get(f"/api/v1/projects/{project.pk}").status_code == 200
    access = effective_access(admin, project)
    assert access["sources"] == [
        {"kind": "system", "id": str(admin.pk), "role": "asoc_administrator"}
    ]
    assert {
        "finding:triage",
        "target:approve",
        "scan:run:dast",
        "credential:write",
        "release:publish",
        "waiver:approve",
    } <= set(access["permissions"])
    foreign = Project.objects.create(
        organization=Organization.objects.create(name="Future org"), name="Future project"
    )
    assert set(accessible_projects(admin)) == {project, foreign}
    assert not accessible_projects(owner).exists()
    assert len(client(admin).get("/api/v1/organizations").data["results"]) == 2
    admin.is_superuser = False
    admin.save()
    assert not accessible_projects(admin).exists()
    assert client(admin).get(f"/api/v1/projects/{foreign.pk}").status_code == 404


def test_only_system_admin_can_manage_users_and_every_change_has_reason(actors, settings):
    settings.AUTH_MODE = "local"
    admin, owner, org, project = actors
    c = client(admin)
    for endpoint in ("/admin/users", "/admin/organizations", "/admin/audit"):
        assert client(owner).get("/api/v1" + endpoint).status_code == 403
    body = {
        "username": "new-person",
        "password": "Fixture-only-strong-Pass-38",
        "email": "test@example.test",
        "reason": "New employee",
    }
    assert (
        c.post("/api/v1/admin/users", {**body, "is_superuser": True}, format="json").status_code
        == 400
    )
    result = c.post("/api/v1/admin/users", body, format="json")
    assert result.status_code == 201, result.data
    user = get_user_model().objects.get(pk=result.data["id"])
    assert user.check_password(body["password"]) and not user.is_superuser
    path = f"/api/v1/admin/users/{user.pk}"
    assert c.patch(path, {"system_role": "administrator"}, format="json").status_code == 400
    assert (
        c.patch(
            path,
            {
                "system_role": "administrator",
                "reason": "Assigned global operational responsibility",
            },
            format="json",
        ).status_code
        == 200
    )
    user.refresh_from_db()
    assert client(user).get(f"/api/v1/projects/{project.pk}").status_code == 200
    assert (
        c.patch(
            path, {"is_active": False, "reason": "Account suspended"}, format="json"
        ).status_code
        == 200
    )
    user.refresh_from_db()
    assert effective_access(user, project)["permissions"] == []
    assert client(user).get("/api/v1/admin/users").status_code == 403
    assert (
        c.patch(
            f"/api/v1/admin/users/{admin.pk}",
            {"is_active": False, "reason": "Self disable"},
            format="json",
        ).status_code
        == 400
    )
    assert (
        c.patch(
            f"/api/v1/admin/users/{admin.pk}",
            {"system_role": "user", "reason": "Self demotion"},
            format="json",
        ).status_code
        == 400
    )
    events = c.get("/api/v1/admin/audit")
    assert events.status_code == 200
    assert len(events.data["system"]) == 3
    assert body["password"] not in str(events.data)


def test_ssо_subject_binding_and_organization_management(actors, settings):
    settings.AUTH_MODE = "oidc"
    settings.OIDC_ISSUER = "https://idp.example.test"
    admin, owner, org, _ = actors
    c = client(admin)
    body = {
        "username": "employee",
        "sso_subject": "immutable-user-id",
        "reason": "Provision approved SSO identity",
    }
    result = c.post("/api/v1/admin/users", body, format="json")
    assert result.status_code == 201, result.data
    user = get_user_model().objects.get(pk=result.data["id"])
    assert not user.has_usable_password()
    assert ExternalIdentity.objects.get(user=user).subject == body["sso_subject"]
    assert (
        c.post("/api/v1/admin/users", {**body, "username": "duplicate"}, format="json").status_code
        == 400
    )
    created = c.post(
        "/api/v1/admin/organizations",
        {"name": "New organization", "reason": "Team isolation"},
        format="json",
    )
    assert created.status_code == 201
    endpoint = "/api/v1/admin/organizations/" + created.data["id"]
    assert (
        c.patch(endpoint, {"name": "Renamed", "reason": "Rename team"}, format="json").status_code
        == 200
    )
    assert (
        c.post(
            endpoint,
            {"user_id": admin.pk, "role": "remove", "reason": "Remove last owner"},
            format="json",
        ).status_code
        == 400
    )
    assert (
        c.post(
            endpoint,
            {"user_id": user.pk, "role": "owner", "reason": "Assign team owner"},
            format="json",
        ).status_code
        == 200
    )
    assert (
        c.post(
            endpoint,
            {"user_id": admin.pk, "role": "remove", "reason": "Delegate team ownership"},
            format="json",
        ).status_code
        == 200
    )
    assert SystemAuditEvent.objects.filter(action="organization.membership_changed").count() == 2
