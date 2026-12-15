"""Bounded Redis Streams transport; PostgreSQL remains the durable task authority.

The stream contains only an opaque dispatch UUID. SQL, credentials and workflow
state must never be copied into Redis. ACK removes the pending obligation but
retains the stream entry; retention requires a separate durable-state-aware policy.
"""

import re
from uuid import UUID

from redis.asyncio import Redis
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import RedisError, ResponseError
from sqlalchemy.engine import make_url

from datapilot.config import Settings
from datapilot.deployment.network import redis_endpoint
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.config import load_password

GROUP = "datapilot-workers-v1"
_MESSAGE_ID = re.compile(r"[0-9]{1,20}-[0-9]{1,20}\Z")
_TRANSPORT_ERRORS = (RedisError, UnicodeError, OSError)
Delivery = tuple[str, str | None]


def _uuid(value: object) -> str | None:
    if not isinstance(value, str) or len(value) != 36:
        return None
    try:
        parsed = UUID(value)
    except ValueError:
        return None
    return value if str(parsed) == value else None


def _unavailable() -> SemanticError:
    return SemanticError("queue_unavailable", "任务队列暂时不可用。", status=503)


class StreamBroker:
    """A local, authenticated transport with fixed stream/group names and no retries."""

    def __init__(self, settings: Settings):
        if not settings.queue_enabled:
            raise SemanticError("queue_disabled", "任务队列尚未启用。", status=503)
        try:
            database = make_url(settings.database_url.get_secret_value()).database
            if database not in {"datapilot", "datapilot_test"}:
                raise ValueError("unsupported queue database")
            password = load_password(settings)
            host, port = redis_endpoint(settings)
            self._client = Redis(
                host=host,
                port=port,
                username="datapilot_queue",
                password=password,
                db=0,
                decode_responses=True,
                protocol=2,
                socket_connect_timeout=2,
                socket_timeout=3,
                health_check_interval=30,
                retry=Retry(NoBackoff(), 0),
                max_connections=4,
            )
        except Exception:
            raise _unavailable() from None
        self.stream = f"datapilot:tasks:v1:{database}"
        self._claim_cursor = "0-0"
        self._claim_consumer: str | None = None
        self._closed = False

    async def __aenter__(self):
        try:
            await self.ensure()
        except BaseException:
            await self.close()
            raise
        return self

    async def __aexit__(self, *_):
        await self.close()

    def _ready(self):
        if self._closed:
            raise _unavailable()

    @staticmethod
    def _consumer(value: str):
        if _uuid(value) is None:
            raise SemanticError("queue_invalid_consumer", "队列消费者标识无效。")

    @staticmethod
    def _deliveries(messages: object) -> list[Delivery]:
        if not isinstance(messages, (list, tuple)):
            raise _unavailable()
        deliveries = []
        for item in messages:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise _unavailable()
            message_id, fields = item
            if not isinstance(message_id, str) or not _MESSAGE_ID.fullmatch(message_id):
                raise _unavailable()
            # Poison payloads retain their valid message ID so the worker can ACK
            # them without invoking a workflow or logging attacker-controlled data.
            dispatch = None
            if isinstance(fields, dict) and set(fields) == {"dispatch_id"}:
                dispatch = _uuid(fields["dispatch_id"])
            deliveries.append((message_id, dispatch))
        return deliveries

    async def ensure(self):
        self._ready()
        try:
            if await self._client.type(self.stream) not in {"none", "stream"}:
                raise _unavailable()
            try:
                await self._client.xgroup_create(self.stream, GROUP, id="0-0", mkstream=True)
            except ResponseError as error:
                if str(error).split(" ", 1)[0] != "BUSYGROUP":
                    raise
        except _TRANSPORT_ERRORS:
            raise _unavailable() from None

    async def publish(self, dispatch_id: str) -> str:
        self._ready()
        if _uuid(dispatch_id) is None:
            raise SemanticError("queue_invalid_dispatch", "队列派发标识无效。")
        try:
            message_id = await self._client.xadd(self.stream, {"dispatch_id": dispatch_id})
        except _TRANSPORT_ERRORS:
            raise _unavailable() from None
        if not isinstance(message_id, str) or not _MESSAGE_ID.fullmatch(message_id):
            raise _unavailable()
        return message_id

    async def receive(self, consumer: str, block_ms: int = 1000) -> list[Delivery]:
        self._ready()
        self._consumer(consumer)
        if type(block_ms) is not int or not 1 <= block_ms <= 2000:
            raise SemanticError("queue_invalid_message", "队列等待时间无效。")
        try:
            response = await self._client.xreadgroup(
                GROUP, consumer, {self.stream: ">"}, count=1, block=block_ms
            )
        except _TRANSPORT_ERRORS:
            raise _unavailable() from None
        if not isinstance(response, (list, tuple)):
            raise _unavailable()
        if not response:
            return []
        if (
            len(response) != 1
            or not isinstance(response[0], (list, tuple))
            or len(response[0]) != 2
            or response[0][0] != self.stream
        ):
            raise _unavailable()
        deliveries = self._deliveries(response[0][1])
        if len(deliveries) > 1:
            raise _unavailable()
        return deliveries

    async def reclaim(self, consumer: str, min_idle_ms: int = 45000) -> list[Delivery]:
        self._ready()
        self._consumer(consumer)
        if type(min_idle_ms) is not int or not 1 <= min_idle_ms <= 3600000:
            raise SemanticError("queue_invalid_message", "队列恢复等待时间无效。")
        if self._claim_consumer != consumer:
            self._claim_consumer = consumer
            self._claim_cursor = "0-0"
        try:
            response = await self._client.xautoclaim(
                self.stream,
                GROUP,
                consumer,
                min_idle_ms,
                start_id=self._claim_cursor,
                count=10,
            )
        except _TRANSPORT_ERRORS:
            raise _unavailable() from None
        if (
            not isinstance(response, (list, tuple))
            or len(response) != 3
            or not isinstance(response[0], str)
            or not _MESSAGE_ID.fullmatch(response[0])
        ):
            raise _unavailable()
        deliveries = self._deliveries(response[1])
        if len(deliveries) > 10:
            raise _unavailable()
        self._claim_cursor = response[0]
        return deliveries

    async def ack(self, message_id: str):
        self._ready()
        if not isinstance(message_id, str) or not _MESSAGE_ID.fullmatch(message_id):
            raise SemanticError("queue_invalid_message", "队列消息标识无效。")
        try:
            await self._client.xack(self.stream, GROUP, message_id)
        except _TRANSPORT_ERRORS:
            raise _unavailable() from None

    async def ping(self) -> bool:
        self._ready()
        try:
            if await self._client.ping() is not True:
                raise _unavailable()
        except _TRANSPORT_ERRORS:
            raise _unavailable() from None
        return True

    async def close(self):
        if not self._closed:
            self._closed = True
            try:
                await self._client.aclose()
            except _TRANSPORT_ERRORS:
                raise _unavailable() from None
