import os

from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
from .body_limit import BodyLimit

application = BodyLimit(get_asgi_application())
