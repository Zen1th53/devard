import io

import pytest
from core.models import (
    ExternalIdentity,
    Group,
    GroupMembership,
    Membership,
    Organization,
    OrganizationMembership,
    Project,
    UserProfile,
)
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from PIL import Image
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db


@pytest.fixture
def account():
    user = get_user_model().objects.create_user(
        username="profile-user", password="testing-profile-pass"
    )
    client = APIClient()
    client.force_authenticate(user)
    return user, client


def image_file():
    output = io.BytesIO()
    Image.new("RGB", (500, 300), "blue").save(output, format="JPEG")
    return SimpleUploadedFile("avatar.jpg", output.getvalue(), content_type="image/jpeg")


def test_profile_is_self_service_without_privilege_or_identity_changes(account):
    user, client = account
    other = get_user_model().objects.create_user(username="other", email="original@example.test")
    ExternalIdentity.objects.create(
        user=user, issuer="https://sso.example.test", subject="immutable-subject"
    )
    original_password = user.password
    result = client.patch(
        "/api/v1/me", {"display_name": "Мария", "email": "maria@example.test"}, format="json"
    )
    assert result.status_code == 200, result.data
    assert result.data["display_name"] == "Мария"
    assert result.data["system_role"] == "user"
    assert result.data["identity_providers"] == ["https://sso.example.test"]
    user.refresh_from_db()
    assert user.username == "profile-user" and user.password == original_password
    assert user.email == "maria@example.test" and not user.is_superuser
    assert ExternalIdentity.objects.get(user=user).subject == "immutable-subject"
    other.refresh_from_db()
    assert other.email == "original@example.test"
    for extra in ({"is_superuser": True}, {"user_id": other.id}, {"roles": ["owner"]}):
        assert (
            client.patch(
                "/api/v1/me",
                {"display_name": "Attack", "email": "ok@example.test", **extra},
                format="json",
            ).status_code
            == 400
        )
    assert (
        client.patch(
            "/api/v1/me", {"display_name": "A", "email": "invalid"}, format="json"
        ).status_code
        == 400
    )
    assert client.get("/api/v1/me").data["display_name"] == "Мария"


def test_avatar_is_decoded_normalized_private_and_deletable(account):
    user, client = account
    assert client.get("/api/v1/me/avatar").status_code == 404
    response = client.post("/api/v1/me/avatar", {"avatar": image_file()}, format="multipart")
    assert response.status_code == 200, response.data
    first_url = response.data["avatar_url"]
    raw = client.get(first_url)
    assert raw["Content-Type"] == "image/png"
    assert raw["Cache-Control"] == "private, no-store"
    with Image.open(io.BytesIO(raw.content)) as image:
        assert image.size == (256, 256) and image.format == "PNG"
    assert (
        client.post("/api/v1/me/avatar", {"avatar": image_file()}, format="multipart").data[
            "avatar_url"
        ]
        != first_url
    )
    assert client.delete("/api/v1/me/avatar").status_code == 200
    assert client.get("/api/v1/me").data["avatar_url"] is None
    assert not UserProfile.objects.get(user=user).avatar
    other = get_user_model().objects.create_user(username="separate-profile")
    client.force_authenticate(other)
    assert client.get(first_url).status_code == 404


@pytest.mark.parametrize(
    "content",
    [
        b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
        b"not an image",
        b"x" * (512 * 1024 + 1),
    ],
)
def test_invalid_avatars_rejected(account, content):
    _, client = account
    result = client.post(
        "/api/v1/me/avatar",
        {"avatar": SimpleUploadedFile("image.png", content, content_type="image/png")},
        format="multipart",
    )
    assert result.status_code == 400
    assert client.get("/api/v1/me").data["avatar_url"] is None


def test_access_lists_actual_roles_and_inheritance_only(account):
    user, client = account
    organization = Organization.objects.create(name="Engineering")
    OrganizationMembership.objects.create(user=user, organization=organization, role="owner")
    parent = Group.objects.create(name="Platform", organization=organization)
    child = Group.objects.create(name="Payments", organization=organization, parent=parent)
    GroupMembership.objects.create(user=user, group=parent, role="security_analyst")
    project = Project.objects.create(name="Billing", organization=organization, group=child)
    Membership.objects.create(user=user, project=project, role="viewer")
    Project.objects.create(name="Hidden project", organization=organization)
    result = client.get("/api/v1/me/access")
    assert [p["name"] for p in result.data["results"]] == ["Billing"]
    row = result.data["results"][0]
    assert {s["role"] for s in row["sources"]} == {"viewer", "security_analyst"}
    assert "finding:triage" in row["permissions"]
    assert "target:approve" not in row["permissions"]
    assert client.get("/api/v1/me").data["system_role"] == "user"
    assert client.get("/api/v1/me").data["organizations"][0]["role"] == "owner"
    GroupMembership.objects.filter(user=user).delete()
    assert "finding:triage" not in client.get("/api/v1/me/access").data["results"][0]["permissions"]


def test_profile_requires_authentication_and_csrf(account):
    user, _ = account
    client = APIClient(enforce_csrf_checks=True)
    for endpoint in ("/me", "/me/avatar", "/me/access"):
        assert client.get("/api/v1" + endpoint).status_code in {401, 403}
    client.force_login(user)
    assert (
        client.patch(
            "/api/v1/me", {"display_name": "A", "email": "a@example.test"}, format="json"
        ).status_code
        == 403
    )
    assert (
        client.post("/api/v1/me/avatar", {"avatar": image_file()}, format="multipart").status_code
        == 403
    )
    assert client.delete("/api/v1/me/avatar").status_code == 403
