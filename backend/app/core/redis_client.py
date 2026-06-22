"""
CyberGuard — Shared Redis Client

A single pooled async client for lightweight app-level uses (refresh-token
denylist, rate limiting, etc.) — separate from Celery's own Redis usage
(result backend / RedBeat), which manages its own connections.
"""
import redis.asyncio as aioredis
from app.core.config import settings

_client: aioredis.Redis | None = None


def get_redis() -> aioredis.Redis:
    global _client
    if _client is None:
        _client = aioredis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=5,
        )
    return _client
