from django.conf import settings
from rest_framework.authentication import SessionAuthentication


class PlatformSessionAuthentication(SessionAuthentication):
    def authenticate(self, request):
        # Switching to OIDC must also reject sessions created by the old local login.
        if settings.AUTH_MODE == "oidc" and request._request.session.get("auth_source") != "oidc":
            return None
        return super().authenticate(request)
