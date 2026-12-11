"""A larger application: a Django service that renders HTML and talks to Redis."""
import redis
from django.conf import settings
from django.http import JsonResponse
import bleach


def sanitize(html):
    return bleach.clean(html)


def cache():
    return redis.Redis(host=settings.REDIS_HOST)


def handler(request):
    return JsonResponse({"ok": True})
