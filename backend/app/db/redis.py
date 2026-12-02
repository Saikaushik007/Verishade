import redis.asyncio as redis
from app.core.config import settings

class RedisClient:
    client = None

    async def connect(self):
        self.client = redis.from_url(settings.REDIS_URL, encoding="utf-8", decode_responses=True)
        print("Connected to Redis")

    async def close(self):
        if self.client:
            await self.client.close()
            print("Closed Redis connection")

redis_client = RedisClient()
