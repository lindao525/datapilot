"""Atomic Redis token buckets for authenticated new analysis requests only.

The three buckets share one Lua execution and Redis TIME. A rejected request
deducts no tokens from any bucket. No input text or credentials enter Redis.
"""

import math
import re
from dataclasses import dataclass

from datapilot.runtime_resources import namespace, new_client
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

# Fixed policy, one shared budget across actions; actions cannot multiply tokens.
RATE_LIMITS = ((60, 12), (30, 6), (20, 4))  # per minute, burst
_NAMESPACE = re.compile(
    r"datapilot:governance:v1:[A-Za-z_][A-Za-z0-9_]{0,62}:(?:proof-[a-f0-9]{32}:)?\Z"
)

TOKEN_BUCKET_SCRIPT = """
local stamp = redis.call('TIME')
local now = tonumber(stamp[1]) * 1000 + math.floor(tonumber(stamp[2]) / 1000)
local tokens, changed, capacities, rates = {}, {}, {}, {}
local retry = 0
for i = 1, #KEYS do
    local rate = tonumber(ARGV[(i-1)*2+1]) / 60000
    local capacity = tonumber(ARGV[(i-1)*2+2])
    local state = redis.call('HMGET', KEYS[i], 'tokens', 'at')
    local count = capacity
    local at = now
    if state[1] or state[2] then
        if not state[1] or not state[2] then return redis.error_reply('invalid bucket') end
        count, at = tonumber(state[1]), tonumber(state[2])
        if not count or not at or count < 0 or count > capacity then
            return redis.error_reply('invalid bucket')
        end
    end
    -- A backwards server clock must not mint tokens.
    local effective = math.max(now, at)
    count = math.min(capacity, count + math.max(0, now-at) * rate)
    tokens[i], changed[i], capacities[i], rates[i] = count, effective, capacity, rate
    if count < 1 then retry = math.max(retry, math.ceil((1-count)/rate)) end
end
if retry > 0 then return {0, retry} end
for i = 1, #KEYS do
    redis.call('HSET', KEYS[i], 'tokens', tokens[i]-1, 'at', changed[i])
    redis.call('PEXPIRE', KEYS[i], math.ceil(capacities[i]/rates[i])+1000)
end
return {1, 0}
"""


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    retry_after_seconds: int


class AdmissionLimiter:
    def __init__(self, client, prefix, *, limits=RATE_LIMITS):
        # Injectable only to isolated internal benchmarks; never HTTP/model input.
        if not isinstance(prefix, str) or _NAMESPACE.fullmatch(prefix) is None:
            raise ValueError("invalid internal governance namespace")
        if len(limits) != 3 or any(
            type(rate) is not int
            or type(burst) is not int
            or not 1 <= rate <= ceiling[0]
            or not 1 <= burst <= ceiling[1]
            for (rate, burst), ceiling in zip(limits, RATE_LIMITS, strict=True)
        ):
            raise ValueError("invalid internal governance limits")
        self.client, self.prefix, self.limits = client, prefix, tuple(limits)

    @classmethod
    def from_settings(cls, settings):
        return cls(
            new_client(settings, role="governance"),
            namespace(settings, role="governance", analytics=False),
        )

    def check(self, scope):
        if not isinstance(scope, TrustedScope) or not scope.principal_id or not scope.org_id:
            raise SemanticError("governance_invalid_scope", "请求缺少可信身份", status=403)
        keys = [
            self.prefix + "global",
            self.prefix + "org:" + digest([scope.org_id]),
            self.prefix + "principal:" + digest([scope.org_id, scope.principal_id]),
        ]
        try:
            result = self.client.eval(
                TOKEN_BUCKET_SCRIPT,
                3,
                *keys,
                *(item for pair in self.limits for item in pair),
            )
            if (
                not isinstance(result, (list, tuple))
                or len(result) != 2
                or any(type(n) is not int for n in result)
                or result[0] not in (0, 1)
                or not 0 <= result[1] <= 60_000
                or (result[0] == 1 and result[1] != 0)
                or (result[0] == 0 and result[1] == 0)
            ):
                raise ValueError
        except Exception:
            raise SemanticError(
                "governance_unavailable",
                "请求准入服务暂时不可用，尚未接受新的分析操作",
                status=503,
            ) from None
        decision = RateDecision(result[0] == 1, math.ceil(result[1] / 1000))
        if not decision.allowed:
            raise SemanticError(
                "analysis_rate_limited",
                "分析请求过于频繁，请稍后重试",
                status=429,
                details={"retry_after_seconds": decision.retry_after_seconds},
            )
        return decision

    def close(self):
        self.client.close()
