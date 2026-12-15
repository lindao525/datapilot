"""One native HTTPS request per reservation; no retries, redirects, search or raw logging."""

import json
import re

import anyio
import httpx2

from datapilot.model.budget import BudgetLedger
from datapilot.model.contracts import (
    INPUT_RESERVATION,
    MAX_OUTPUT_TOKENS,
    MODEL,
    PRICE_VERSION,
    PROMPT_VERSION,
    cost_micro,
    parse_proposal,
    request_body,
)
from datapilot.model.errors import ModelError
from datapilot.model.settings import load_credential
from datapilot.observability import current_recorder
from datapilot.persistence.local import credentials
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest

REQUEST_TIMEOUT_SECONDS = 45


class ModelService:
    def __init__(self, settings, platform_engine, *, transport=None):
        self.settings = settings
        self.credential = load_credential(settings.data_dir)
        self.ledger = BudgetLedger(platform_engine)
        self.transport = transport
        self.profile = {
            "model": MODEL,
            "deployment": self.credential.host.removeprefix("https://"),
            "price_version": PRICE_VERSION,
            "prompt_version": PROMPT_VERSION,
            "input_reservation_tokens": INPUT_RESERVATION,
            "max_output_tokens": MAX_OUTPUT_TOKENS,
            "thinking": False,
            "search": False,
        }

    async def _request(self, body):
        # A read timeout alone restarts with every chunk. This cancellation scope
        # bounds connect, response headers and the complete body with one deadline.
        with anyio.fail_after(REQUEST_TIMEOUT_SECONDS):
            async with httpx2.AsyncClient(
                timeout=httpx2.Timeout(
                    REQUEST_TIMEOUT_SECONDS,
                    connect=min(5, REQUEST_TIMEOUT_SECONDS),
                    pool=min(5, REQUEST_TIMEOUT_SECONDS),
                ),
                follow_redirects=False,
                transport=self.transport,
                trust_env=False,
                limits=httpx2.Limits(max_connections=1, max_keepalive_connections=0),
            ) as client:
                async with client.stream(
                    "POST",
                    self.credential.host + "/api/v1/services/aigc/text-generation/generation",
                    headers={
                        "Authorization": "Bearer " + self.credential.api_key.get_secret_value()
                    },
                    json=body,
                ) as response:
                    raw = bytearray()
                    async for part in response.aiter_bytes():
                        if len(raw) + len(part) > 262144:
                            raise ModelError("model_response_limit", "模型响应超过上限")
                        raw.extend(part)
                    return response.status_code, raw

    def propose(self, question, scope, reference_date, mode="intent", *, expected_query=None):
        body = request_body(question, scope, reference_date, mode, expected_query=expected_query)
        return self._generate(
            question,
            scope,
            body,
            lambda content: parse_proposal(content, scope, mode),
            self.profile,
        )

    def plan(self, question, scope, reference_date, *, context, recovery=None):
        from datapilot.model.planning import PLAN_PROMPT_VERSION, parse_decision, planning_body

        body = planning_body(question, scope, reference_date, context)
        return self._generate(
            question,
            scope,
            body,
            parse_decision,
            self.profile | {"prompt_version": PLAN_PROMPT_VERSION, "purpose": "task_planning"},
            recovery=recovery,
        )

    def _generate(self, question, scope, body, parser, profile, *, recovery=None):
        """Share credentials, one-shot transport and settlement across strict contracts."""
        protected = [self.credential.api_key.get_secret_value()]
        for field in ("database_url", "analytics_database_url"):
            value = getattr(self.settings, field, None)
            if value:
                from sqlalchemy.engine import make_url

                protected.extend(
                    [value.get_secret_value(), make_url(value.get_secret_value()).password]
                )
        try:
            data_root = self.settings.data_dir.resolve()
            secret_root = (data_root / "secrets").resolve()
            local_db_path = data_root / "secrets/db-local.json"
            if secret_root.parent != data_root or local_db_path.resolve().parent != secret_root:
                raise ValueError("local database credential path escaped")
            if local_db_path.exists() or local_db_path.is_symlink():
                protected.extend(credentials(self.settings)["passwords"].values())
            # Recovery remains optional for legacy model calls, but its existing
            # private key must never become provider input through any JSON leaf.
            recovery_path = data_root / "secrets/recovery.key"
            if recovery_path.exists() or recovery_path.is_symlink():
                from datapilot.recovery.crypto import _key, _read_private

                if (
                    recovery_path.resolve().parent != secret_root
                    or recovery_path.is_symlink()
                    or recovery_path.is_junction()
                ):
                    raise ValueError("recovery credential path escaped")
                raw_key = _read_private(recovery_path, limit=44)
                _key(raw_key)
                protected.append(raw_key.decode("ascii"))
            for operations, name in (
                (False, "redis-password.txt"),
                (True, "redis-ops-password.txt"),
            ):
                queue_path = data_root / "secrets" / name
                if queue_path.exists() or queue_path.is_symlink():
                    from datapilot.tasks.config import load_password

                    protected.append(load_password(self.settings, operations=operations))
            from datapilot.runtime_resources import load_cache_key
            from datapilot.runtime_resources import load_password as load_runtime_password

            for role, name in (
                ("cache", "redis-cache-password.txt"),
                ("governance", "redis-governance-password.txt"),
                ("ops", "redis-runtime-ops-password.txt"),
            ):
                path = data_root / "secrets" / name
                if path.exists() or path.is_symlink():
                    protected.append(load_runtime_password(self.settings, role=role))
            cache_key = data_root / "secrets/query-cache.key"
            if cache_key.exists() or cache_key.is_symlink():
                protected.append(load_cache_key(self.settings).decode("ascii"))
        except Exception:
            raise ModelError(
                "model_not_configured", "本项目私有凭据保护配置无效", status=503
            ) from None
        access_path = getattr(self.settings, "semantic_access_file", None)
        if access_path is not None:
            try:
                protected.extend(
                    record.token.get_secret_value() for record in load_access(access_path)
                )
            except Exception:
                raise ModelError(
                    "model_not_configured", "本项目私有凭据保护配置无效", status=503
                ) from None
        try:
            # User content is a JSON string inside the outer request. Decode our
            # own envelope so JSON escaping cannot conceal a known credential.
            pending = [body, json.loads(body["input"]["messages"][1]["content"])]
            strings = [question]
            while pending:
                value = pending.pop()
                if isinstance(value, str):
                    strings.append(value)
                elif isinstance(value, dict):
                    pending.extend(value.keys())
                    pending.extend(value.values())
                elif isinstance(value, (list, tuple)):
                    pending.extend(value)
        except Exception:
            raise ModelError("model_invalid_request", "模型请求上下文未通过发送前检查") from None
        if any(secret and secret in value for secret in protected for value in strings):
            raise ModelError("model_sensitive_input", "请求包含本地凭据，未发送模型请求")
        if recovery is not None:
            cached = recovery.cached()
            if cached is not None:
                # Reuse is a local receipt fact, never a second provider request.
                # Read only its existing identifier; do not forward its payload.
                with current_recorder().span(
                    "reuse",
                    "model_receipt_reused",
                    model_call_id=cached["receipt"]["model_call_id"],
                ) as span:
                    span.outcome("success", "reused")
                return cached
        identifier = self.ledger.reserve(
            scope,
            request_sha256=digest(body),
            estimated_micro=cost_micro(INPUT_RESERVATION, MAX_OUTPUT_TOKENS),
            profile_sha256=digest(profile),
            **({"on_reserved": recovery.on_reserved} if recovery is not None else {}),
        )
        usage, request_id, error, parsed, validation = None, None, None, None, None
        try:
            # This is transport timing only. Parsing, financial settlement and
            # eventual task success remain separate facts in their own ledgers.
            with current_recorder().span(
                "model",
                "model_request",
                model_call_id=identifier,
            ) as span:
                status, raw = anyio.run(self._request, body)
                span.outcome("success" if status == 200 else "failed")
            if status != 200:
                code = {
                    401: "model_authentication",
                    403: "model_permission",
                    429: "model_rate_limited",
                }.get(status, "model_provider_unavailable")
                raise ModelError(code, "模型供应商拒绝请求或暂不可用", status=503)
            envelope = json.loads(raw)
            u = envelope["usage"]
            inputs, outputs = u["input_tokens"], u["output_tokens"]
            if any(type(n) is not int or not 0 <= n <= 2000000 for n in (inputs, outputs)):
                raise ValueError("invalid usage")
            usage = (inputs, outputs)
            rid = envelope.get("request_id")
            request_id = (
                rid if isinstance(rid, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", rid) else None
            )
            if inputs > INPUT_RESERVATION or outputs > MAX_OUTPUT_TOKENS:
                raise ModelError("usage_overrun", "模型用量超出保守预留，暂停后续调用")
            choices = envelope["output"]["choices"]
            if len(choices) != 1 or choices[0]["finish_reason"] != "stop":
                raise ModelError("model_incomplete", "模型输出未正常完成，不交付截断内容")
            message = choices[0]["message"]
            if message.get("role") != "assistant" or message.get("tool_calls"):
                raise ValueError("unexpected tool call")
            parsed, validation = parser(message["content"])
        except (TimeoutError, httpx2.TimeoutException):
            error = ModelError("model_timeout", "模型请求超时，执行及费用待核对", status=504)
        except httpx2.HTTPError:
            error = ModelError("model_transport", "模型连接异常，执行及费用待核对", status=502)
        except ModelError as exc:
            error = exc
        except Exception:
            error = ModelError("model_invalid_response", "模型响应结构或用量无效")
        if error:
            error.details = {
                "model_call_id": str(identifier),
                "execution_uncertain": usage is None,
            }
            if recovery is not None:
                error = ModelError(
                    error.code,
                    "模型请求未交付有效结果，请根据错误代码核对",
                    status=error.status,
                    details=error.details,
                )
        result = None

        def response(settlement):
            return self._response(identifier, profile, usage, request_id, settlement, parsed)

        def record_settlement(connection, settlement):
            nonlocal result
            receipt = self._receipt(identifier, profile, usage, request_id, settlement)
            if error:
                payload = {
                    "error": {
                        "code": error.code,
                        "message": "模型请求未交付有效结果，请根据错误代码核对",
                        "status": error.status,
                        "details": error.details,
                    },
                    "receipt": receipt,
                }
            else:
                result = response(settlement)
                result["validation"] = validation
                payload = {"result": result}
            recovery.on_settled(connection, settlement, payload)

        try:
            settlement = self.ledger.settle(
                identifier,
                actual_micro=cost_micro(*usage) if usage else None,
                input_tokens=usage[0] if usage else None,
                output_tokens=usage[1] if usage else None,
                code=error.code if error else "ok",
                provider_request_id=request_id,
                **({"on_settled": record_settlement} if recovery is not None else {}),
            )
        except Exception:
            raise ModelError(
                "model_budget_unavailable",
                "模型账本结算失败，暂停交付并保留预留",
                status=503,
                details={"model_call_id": str(identifier), "execution_uncertain": True},
            ) from None
        if error:
            raise error from None
        if recovery is not None:
            return result
        result = response(settlement)
        result["validation"] = validation
        return result

    @staticmethod
    def _response(identifier, profile, usage, request_id, settlement, parsed):
        """Build the very result persisted inside settlement, also returned to its caller."""
        return {
            "proposal": parsed.model_dump(mode="json"),
            "execution_status": "proposed_not_executed",
            "receipt": ModelService._receipt(identifier, profile, usage, request_id, settlement),
        }

    @staticmethod
    def _receipt(identifier, profile, usage, request_id, settlement):
        return {
            "model_call_id": str(identifier),
            "model": MODEL,
            "price_version": PRICE_VERSION,
            "profile_sha256": digest(profile),
            "provider_request_id": request_id,
            "input_tokens": usage[0] if usage else None,
            "output_tokens": usage[1] if usage else None,
            "cost_micro_cny": cost_micro(*usage) if usage else None,
            "reserved_micro_cny": cost_micro(INPUT_RESERVATION, MAX_OUTPUT_TOKENS),
            "settlement": settlement,
        }
