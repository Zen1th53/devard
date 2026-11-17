import pytest
from core.authorization import accessible_projects, effective_access
from core.models import (
    Group,
    GroupMembership,
    Membership,
    Organization,
    OrganizationMembership,
    Project,
)
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError as ModelValidationError
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db


@pytest.fixture
def scope():
    users = {
        name: get_user_model().objects.create_user(username=name)
        for name in (
            "owner",
            "viewer",
            "developer",
            "analyst",
            "maintainer",
            "approver",
            "group_owner",
            "outsider",
            "admin",
        )
    }
    users["admin"].is_superuser = True
    users["admin"].save()
    org = Organization.objects.create(name="A")
    other = Organization.objects.create(name="B")
    root = Group.objects.create(organization=org, name="Team")
    child = Group.objects.create(organization=org, parent=root, name="Child")
    project = Project.objects.create(organization=org, group=child, name="One")
    foreign = Project.objects.create(organization=other, name="Secret")
    OrganizationMembership.objects.create(organization=org, user=users["owner"], role="owner")
    roles = {
        "owner": "owner",
        "viewer": "viewer",
        "developer": "developer",
        "analyst": "security_analyst",
        "maintainer": "maintainer",
        "approver": "security_approver",
    }
    for name, role in roles.items():
        OrganizationMembership.objects.get_or_create(
            organization=org, user=users[name], defaults={"role": "member"}
        )
        Membership.objects.create(project=project, user=users[name], role=role)
    GroupMembership.objects.create(group=root, user=users["group_owner"], role="group_owner")
    return users, org, root, child, project, foreign


def client(user):
    api = APIClient()
    api.force_authenticate(user)
    return api


def test_role_matrix_and_no_superuser_content_bypass(scope):
    users, _, _, _, project, foreign = scope
    for name in ("owner", "viewer", "developer", "analyst", "maintainer", "approver"):
        api = client(users[name])
        assert api.get(f"/api/v1/projects/{project.id}").status_code == 200
        assert api.get(f"/api/v1/projects/{foreign.id}").status_code == 404
        permissions = api.get(f"/api/v1/projects/{project.id}/permissions").data["permissions"]
        assert ("source:read" in permissions) == (
            name in {"owner", "developer", "analyst", "maintainer"}
        )
        assert ("waiver:approve" in permissions) == (name == "approver")
        assert api.get(f"/api/v1/projects/{project.id}/members").status_code == (
            200 if name in {"owner", "maintainer"} else 403
        )
    for name in ("outsider", "admin", "group_owner"):
        assert client(users[name]).get(f"/api/v1/projects/{project.id}").status_code == 404


def test_additive_inheritance_and_immediate_revocation(scope):
    users, _, root, _, project, _ = scope
    user = users["outsider"]
    grant = GroupMembership.objects.create(group=root, user=user, role="developer")
    Membership.objects.create(project=project, user=user, role="security_approver")
    assert set(accessible_projects(user).values_list("id", flat=True)) == {project.id}
    access = effective_access(user, project)
    assert {"source:read", "waiver:approve"} <= set(access["permissions"])
    assert {source["kind"] for source in access["sources"]} == {"project", "group"}
    grant.delete()
    assert "source:read" not in effective_access(user, project)["permissions"]
    Membership.objects.filter(project=project, user=user).delete()
    assert not accessible_projects(user).exists()


def test_project_creation_requires_namespace_permission(scope):
    users, org, root, child, _, foreign = scope
    endpoint = "/api/v1/projects"
    payload = {"organization_id": str(org.id), "name": "New project"}
    assert client(users["developer"]).post(endpoint, payload, format="json").status_code == 403
    response = client(users["owner"]).post(endpoint, payload, format="json")
    assert response.status_code == 201
    assert "membership:owner" in response.data["permissions"]
    assert client(users["group_owner"]).post(endpoint, payload, format="json").status_code == 403
    payload["group_id"] = str(child.id)
    assert client(users["group_owner"]).post(endpoint, payload, format="json").status_code == 201
    payload["group_id"] = str(
        Group.objects.create(organization=foreign.organization, name="Wrong org").id
    )
    assert client(users["owner"]).post(endpoint, payload, format="json").status_code == 404


def test_membership_escalation_and_last_owner(scope):
    users, _, _, _, project, _ = scope
    endpoint = f"/api/v1/projects/{project.id}/members"
    payload = {"user_id": users["viewer"].id, "role": "owner"}
    assert client(users["maintainer"]).post(endpoint, payload, format="json").status_code == 403
    assert (
        client(users["owner"])
        .post(endpoint, {"user_id": users["owner"].id, "role": "security_approver"}, format="json")
        .status_code
        == 403
    )
    owner = Membership.objects.get(project=project, user=users["owner"])
    assert client(users["owner"]).delete(f"{endpoint}/{owner.id}").status_code == 400
    granted = client(users["owner"]).post(endpoint, payload, format="json")
    assert granted.status_code == 201
    assert client(users["owner"]).delete(f"{endpoint}/{granted.data['id']}").status_code == 204
    assert "source:read" not in effective_access(users["viewer"], project)["permissions"]


def test_group_integrity_and_cycle(scope):
    _, org, root, child, _, foreign = scope
    root.parent = child
    with pytest.raises(ModelValidationError):
        root.save()
    with pytest.raises(ModelValidationError):
        Group.objects.create(organization=foreign.organization, parent=child, name="Bad")
    with pytest.raises(ModelValidationError):
        Project.objects.create(
            organization=org,
            group=Group.objects.create(organization=foreign.organization, name="B"),
            name="Bad project",
        )


def test_group_role_api_scope_audit_and_revocation(scope):
    from core.models import GroupAccessEvent

    users, org, root, child, project, foreign = scope
    endpoint = f"/api/v1/groups/{root.id}/members"
    owner = client(users["group_owner"])
    for name in ("viewer", "maintainer", "admin", "outsider"):
        assert client(users[name]).get(endpoint).status_code == 404
    payload = {"user_id": users["viewer"].id, "role": "developer"}
    result = owner.post(endpoint, payload, format="json")
    assert result.status_code == 201
    assert owner.post(endpoint, payload, format="json").data["id"] == result.data["id"]
    assert GroupAccessEvent.objects.filter(action="role.granted").count() == 1
    assert "source:read" in effective_access(users["viewer"], project)["permissions"]
    assert owner.delete(f"/api/v1/groups/{child.id}/members/{result.data['id']}").status_code == 404
    assert owner.delete(f"{endpoint}/{result.data['id']}").status_code == 204
    assert "source:read" not in effective_access(users["viewer"], project)["permissions"]
    assert GroupAccessEvent.objects.filter(action="role.revoked", subject=users["viewer"]).exists()
    last = GroupMembership.objects.get(group=root, role="group_owner")
    assert owner.delete(f"{endpoint}/{last.id}").status_code == 400
    assert (
        owner.post(
            endpoint,
            {"user_id": users["group_owner"].id, "role": "security_approver"},
            format="json",
        ).status_code
        == 403
    )
    foreign_user = get_user_model().objects.create_user(username="foreign-member")
    OrganizationMembership.objects.create(organization=foreign.organization, user=foreign_user)
    assert (
        owner.post(endpoint, {**payload, "user_id": foreign_user.id}, format="json").status_code
        == 404
    )
    assert owner.post(endpoint, {**payload, "role": "invalid"}, format="json").status_code == 400
    assert owner.post(endpoint, {**payload, "extra": True}, format="json").status_code == 400
    assert (
        owner.post(f"/api/v1/groups/{child.id}/members", payload, format="json").status_code == 201
    )
    assert client(users["viewer"]).get(f"/api/v1/groups/{child.id}/members").status_code == 404
