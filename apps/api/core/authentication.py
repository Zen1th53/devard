from django.conf import settings
from rest_framework.authentication import SessionAuthentication
from rest_framework.exceptions import NotAuthenticated


def exception_handler(exc, context):
    from rest_framework.views import exception_handler as drf_exception_handler

    response = drf_exception_handler(exc, context)
    if response is not None and isinstance(exc, NotAuthenticated):
        response.data = {"detail": "Сессия входа истекла или отсутствует. Войдите снова.", "code": "authentication_required"}
    return response


class PlatformSessionAuthentication(SessionAuthentication):
    def authenticate(self, request):
        # Switching to OIDC must also reject sessions created by the old local login.
        if settings.AUTH_MODE == "oidc" and request._request.session.get("auth_source") != "oidc":
            return None
        return super().authenticate(request)
