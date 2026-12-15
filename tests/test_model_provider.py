"""Provider contract checks use an in-memory ledger and never contact a model service."""

import json
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import anyio
import httpx2
import pytest
from pydantic import ValidationError

from datapilot.model import contracts, provider
from datapilot.model.contracts import (
    INPUT_RESERVATION,
    MAX_BODY_BYTES,
    MAX_OUTPUT_TOKENS,
    cost_micro,
    parse_proposal,
    request_body,
)
from datapilot.model.errors import ModelError
from datapilot.model.settings import ModelCredential, load_credential
from datapilot.query.examples import CHANNEL_NET_SQL
from datapilot.semantic.catalog import CURRENT_VERSION, load_catalog
from datapilot.semantic.execute import fraction
from datapilot.semantic.models import DimensionFilter, QueryRequest

REFERENCE_DATE = date(2026, 10, 23)
FAKE_KEY = "test-only-model-secret-never-a-real-key"
CALL_ID = UUID("0e39d12e-093a-42da-9498-9cd847ebac38")


def intent_proposal(**changes):
    return {
        "outcome": "ready",
        "query": {
            "catalog_version": CURRENT_VERSION,
            "metrics": ["net_sales"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        },
        "sql": None,
        "clarification": None,
    } | changes


def envelope(content=None, *, inputs=100, outputs=50, finish="stop", **changes):
    return {
        "request_id": "fake-request-001",
        "usage": {"input_tokens": inputs, "output_tokens": outputs},
        "output": {
            "choices": [
                {
                    "finish_reason": finish,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(intent_proposal()) if content is None else content,
                    },
                }
            ]
        },
    } | changes


class MemoryLedger:
    def __init__(self, _engine):
        self.reservations = []
        self.settlements = []

    def reserve(self, scope, **values):
        self.reservations.append((scope, values))
        return CALL_ID

    def settle(self, identifier, **values):
        self.settlements.append((identifier, values))
        return "settled" if values["actual_micro"] is not None else "uncertain"


@pytest.fixture
def service_factory(tmp_path, monkeypatch):
    private = tmp_path / "secrets"
    private.mkdir()
    (private / "model-local.json").write_text(
        json.dumps({"host": "https://dashscope.aliyuncs.com", "api_key": FAKE_KEY}),
        encoding="utf-8",
    )
    monkeypatch.setattr(provider, "BudgetLedger", MemoryLedger)

    def make(handler):
        return provider.ModelService(
            SimpleNamespace(data_dir=tmp_path),
            object(),
            transport=httpx2.MockTransport(handler),
        )

    return make


def test_valid_contract_requires_explicit_calendar_and_returns_unexecuted_plan(gateway_scope):
    proposal, validation = parse_proposal(json.dumps(intent_proposal()), gateway_scope, "intent")
    assert proposal.outcome == "ready"
    assert validation["execution_status"] == "planned_not_executed"
    assert validation["utc_period"]["start_inclusive"] == "2026-08-31T16:00:00+00:00"
    sql = intent_proposal(query=None, sql=CHANNEL_NET_SQL)
    _, validation = parse_proposal(json.dumps(sql), gateway_scope, "sql")
    assert len(validation["fingerprint"]) == 64
    assert validation["cost_checked"] is False


@pytest.mark.parametrize(
    "content",
    [
        '{"outcome":"clarify","outcome":"ready","query":null,"sql":null,"clarification":"问"}',
        '{"outcome":"clarify","query":null,"sql":null,"clarification":"问"',
        '```json\n{"outcome":"unsupported","query":null,"sql":null,"clarification":"问"}\n```',
        '[{"outcome":"clarify"}]',
        "null",
        json.dumps(intent_proposal(credential=FAKE_KEY)),
        json.dumps(intent_proposal(clarification="不应同时说明")),
        json.dumps(intent_proposal(query=None, sql="SELECT count(*) FROM retail.metric_events")),
        json.dumps(intent_proposal(query=None)),
        '{"outcome":"clarify","query":null,"sql":null,"clarification":NaN}',
        json.dumps(intent_proposal(outcome="clarify", clarification="问")),
        json.dumps(intent_proposal(outcome="unsupported", query=None, clarification="")),
    ],
)
def test_untrusted_json_is_rejected_without_echoing_input(content, gateway_scope):
    with pytest.raises(ModelError) as error:
        parse_proposal(content, gateway_scope, "intent")
    assert error.value.code == "model_invalid_proposal"
    assert FAKE_KEY not in json.dumps(error.value.public())
    assert "SELECT" not in error.value.message


@pytest.mark.parametrize("outcome", ["clarify", "unsupported"])
def test_non_ready_contract_has_no_executable_fields(outcome, gateway_scope):
    proposal, validation = parse_proposal(
        json.dumps(intent_proposal(outcome=outcome, query=None, clarification="请明确指标口径")),
        gateway_scope,
        "intent",
    )
    assert proposal.sql is None and proposal.query is None
    assert validation is None


@pytest.mark.parametrize(
    "query_changes",
    [
        {"metrics": ["销售额"]},
        {"metrics": ["private_profit"]},
        {"org_id": "other-organization"},
        {"metrics": ["net_sales_growth"]},
        {"group_by": ["customer"]},
        {"period": {"kind": "calendar_month", "start": "2026-09-02", "end": "2026-10-01"}},
    ],
)
def test_intent_must_pass_semantic_validation(query_changes, gateway_scope):
    value = intent_proposal()
    value["query"].update(query_changes)
    with pytest.raises(ModelError, match="语义或权限"):
        parse_proposal(json.dumps(value), gateway_scope, "intent")


def test_metric_and_dimension_permissions_apply_to_model_proposal(gateway_scope):
    limited = gateway_scope.model_copy(
        update={"metric_ids": frozenset({"paid_amount"}), "dimension_ids": frozenset({"channel"})}
    )
    with pytest.raises(ModelError):
        parse_proposal(json.dumps(intent_proposal()), limited, "intent")
    value = intent_proposal()
    value["query"].update(metrics=["paid_amount"], group_by=["region"])
    with pytest.raises(ModelError):
        parse_proposal(json.dumps(value), limited, "intent")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT count(*) FROM retail.metric_events; DELETE FROM retail.orders",
        "SELECT pg_sleep(10) FROM retail.metric_events",
        "SELECT org_id FROM retail.metric_events",
        "SELECT count(*) FROM retail.orders",
        "SELECT count(*) FROM pg_catalog.pg_authid",
    ],
)
def test_sql_proposal_cannot_bypass_existing_gateway(sql, gateway_scope):
    with pytest.raises(ModelError) as error:
        parse_proposal(json.dumps(intent_proposal(query=None, sql=sql)), gateway_scope, "sql")
    assert error.value.code == "model_invalid_proposal"


def test_sql_mode_rejects_intent_shape_and_limited_metric_scope(gateway_scope):
    with pytest.raises(ModelError):
        parse_proposal(json.dumps(intent_proposal()), gateway_scope, "sql")
    limited = gateway_scope.model_copy(update={"metric_ids": frozenset({"paid_amount"})})
    with pytest.raises(ModelError):
        parse_proposal(json.dumps(intent_proposal(query=None, sql=CHANNEL_NET_SQL)), limited, "sql")


def test_prompt_contains_only_authorized_metadata_without_identity_or_mandatory_values(
    gateway_scope,
):
    private = gateway_scope.model_copy(
        update={
            "principal_id": "private-principal-7",
            "org_id": "private-organization-7",
            "label": "私有组织标记",
            "metric_ids": frozenset({"paid_amount"}),
            "dimension_ids": frozenset({"channel"}),
            "mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),),
        }
    )
    body = request_body("上月支付商品金额", private, REFERENCE_DATE, "intent")
    encoded = json.dumps(body, ensure_ascii=False)
    user = json.loads(body["input"]["messages"][1]["content"])
    visible = user["authorized_catalog"]
    assert {metric["id"] for metric in visible["metrics"]} == {"paid_amount"}
    assert {item["id"] for item in visible["dimensions"]} == {"channel"}
    assert "region_id" not in visible["dataset"]["columns"]
    assert "org_id" not in visible["dataset"]["columns"]
    assert "relation_paths" not in visible["dataset"]
    assert "join_rule" not in visible["dataset"]
    assert "scope" not in visible
    assert {item["id"] for item in visible["dimension_values"]["dimensions"]} == {"channel"}
    for secret in (private.principal_id, private.org_id, private.label, FAKE_KEY):
        assert secret not in encoded
    assert "net_sales" not in encoded
    assert body["parameters"]["enable_search"] is False
    assert body["parameters"]["enable_thinking"] is False
    assert body["parameters"]["max_tokens"] == MAX_OUTPUT_TOKENS
    assert len(encoded.encode()) <= MAX_BODY_BYTES


@pytest.mark.parametrize(
    "question,reference,mode",
    [
        ("", REFERENCE_DATE, "intent"),
        ("中" * 667, REFERENCE_DATE, "intent"),
        ("问题", "2026-10-23", "intent"),
        ("问题", REFERENCE_DATE, "tools"),
    ],
)
def test_invalid_request_rejected_before_reservation(question, reference, mode, gateway_scope):
    with pytest.raises(ModelError):
        request_body(question, gateway_scope, reference, mode)


def test_complete_request_byte_limit_is_distinct_from_question_limit(monkeypatch, gateway_scope):
    monkeypatch.setattr(contracts, "MAX_BODY_BYTES", 100)
    with pytest.raises(ModelError) as error:
        request_body("正常问题", gateway_scope, REFERENCE_DATE, "intent")
    assert error.value.code == "model_input_limit"


@pytest.mark.parametrize(
    "question", ["\ud800", "问题\udfff", None, 123, ["问题"], {"q": "问题"}, b"question"]
)
def test_invalid_unicode_and_non_string_questions_never_reserve_or_call(
    question, service_factory, gateway_scope
):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(200, json=envelope())

    service = service_factory(handler)
    with pytest.raises(ModelError) as error:
        service.propose(question, gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_input_limit"
    assert not service.ledger.reservations
    assert not service.ledger.settlements
    assert not calls


def test_partial_metric_scope_sql_mode_is_refused_before_reservation_and_transport(
    service_factory, gateway_scope
):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(200, json=envelope())

    scope = gateway_scope.model_copy(update={"metric_ids": frozenset({"paid_amount"})})
    service = service_factory(handler)
    with pytest.raises(ModelError) as error:
        service.propose("2026年9月支付商品金额", scope, REFERENCE_DATE, mode="sql")
    assert error.value.code == "sql_access_not_granted"
    assert not service.ledger.reservations
    assert not service.ledger.settlements
    assert not calls


def test_known_local_access_token_is_not_sent_or_reserved(tmp_path, service_factory, gateway_scope):
    token = "fake-local-semantic-token-" + "a" * 32
    private_access = tmp_path / "secrets/semantic-access-test.json"
    private_access.write_text(
        json.dumps(
            {"principals": [{"token": token, "scope": gateway_scope.model_dump(mode="json")}]}
        ),
        encoding="utf-8",
    )
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(200, json=envelope())

    service = service_factory(handler)
    service.settings.semantic_access_file = private_access
    with pytest.raises(ModelError) as error:
        service.propose("请检查我粘贴的本地凭据 " + token, gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_sensitive_input"
    assert token not in str(error.value.public())
    assert not calls
    assert not service.ledger.reservations
    assert not service.ledger.settlements


def test_corrupt_access_protection_config_fails_closed_without_echo(
    tmp_path, service_factory, gateway_scope
):
    private_access = tmp_path / "secrets/semantic-access-test.json"
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(200, json=envelope())

    service = service_factory(handler)
    private_access.write_text(FAKE_KEY, encoding="utf-8")
    service.settings.semantic_access_file = private_access
    with pytest.raises(ModelError) as error:
        service.propose("净额", gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_not_configured"
    assert FAKE_KEY not in str(error.value.public())
    assert not calls
    assert not service.ledger.reservations


@pytest.mark.parametrize(
    "host",
    [
        "https://dashscope.aliyuncs.com",
        "https://private-01.cn-beijing.maas.aliyuncs.com",
    ],
)
def test_credential_allows_only_pinned_beijing_https_forms(host):
    assert ModelCredential(host=host, api_key=FAKE_KEY).host == host


@pytest.mark.parametrize(
    "host",
    [
        "http://dashscope.aliyuncs.com",
        "https://dashscope.aliyuncs.com.evil.example",
        "https://dashscope.aliyuncs.com@evil.example",
        "https://evil.example@dashscope.aliyuncs.com",
        "https://dashscope.aliyuncs.com/path",
        "https://dashscope.aliyuncs.com:443",
        "https://dashscope-intl.aliyuncs.com",
        "https://x.cn-shanghai.maas.aliyuncs.com",
        "https://127.0.0.1",
        "https://dashscope.aliyuncs.com?api_key=" + FAKE_KEY,
    ],
)
def test_credential_rejects_other_origins_and_userinfo(host):
    with pytest.raises(ValidationError):
        ModelCredential(host=host, api_key=FAKE_KEY)


def test_missing_or_corrupt_private_config_is_sanitized(tmp_path):
    with pytest.raises(ModelError) as error:
        load_credential(tmp_path)
    assert error.value.code == "model_not_configured"
    assert str(tmp_path) not in error.value.message
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets/model-local.json").write_text(FAKE_KEY, encoding="utf-8")
    with pytest.raises(ModelError) as error:
        load_credential(tmp_path)
    assert FAKE_KEY not in str(error.value)


def test_success_reserves_before_single_post_then_settles_actual_usage(
    service_factory, gateway_scope
):
    requests = []

    def handler(request):
        assert len(service.ledger.reservations) == 1
        requests.append(request)
        assert request.method == "POST"
        assert str(request.url).endswith("/api/v1/services/aigc/text-generation/generation")
        assert request.headers["authorization"] == "Bearer " + FAKE_KEY
        assert len(request.content) <= MAX_BODY_BYTES
        return httpx2.Response(200, json=envelope())

    service = service_factory(handler)
    result = service.propose("2026年9月净销售额", gateway_scope, REFERENCE_DATE)
    assert len(requests) == 1
    _, reservation = service.ledger.reservations[0]
    assert reservation["estimated_micro"] == cost_micro(INPUT_RESERVATION, MAX_OUTPUT_TOKENS)
    assert len(reservation["request_sha256"]) == len(reservation["profile_sha256"]) == 64
    assert result["receipt"]["input_tokens"] == 100
    assert result["receipt"]["cost_micro_cny"] == cost_micro(100, 50) == 180
    assert result["execution_status"] == "proposed_not_executed"
    assert service.ledger.settlements == [
        (
            CALL_ID,
            {
                "actual_micro": 180,
                "input_tokens": 100,
                "output_tokens": 50,
                "code": "ok",
                "provider_request_id": "fake-request-001",
            },
        )
    ]
    assert FAKE_KEY not in json.dumps(result)


@pytest.mark.parametrize(
    "status,code",
    [
        (401, "model_authentication"),
        (403, "model_permission"),
        (429, "model_rate_limited"),
        (503, "model_provider_unavailable"),
        (302, "model_provider_unavailable"),
    ],
)
def test_http_failure_never_retries_or_redirects_and_keeps_unknown_reservation(
    status, code, service_factory, gateway_scope
):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(
            status, json=envelope(FAKE_KEY), headers={"Location": "https://evil.example/"}
        )

    service = service_factory(handler)
    with pytest.raises(ModelError) as error:
        service.propose("净额", gateway_scope, REFERENCE_DATE)
    assert error.value.code == code
    assert len(calls) == 1
    settlement = service.ledger.settlements[0][1]
    assert settlement["actual_micro"] is None
    assert settlement["input_tokens"] is None
    assert settlement["code"] == code
    assert error.value.details == {"model_call_id": str(CALL_ID), "execution_uncertain": True}
    assert FAKE_KEY not in str(error.value.public())


@pytest.mark.parametrize(
    "kind,code", [(httpx2.ReadTimeout, "model_timeout"), (httpx2.ConnectError, "model_transport")]
)
def test_network_failure_preserves_reservation_without_echo_or_retry(
    kind, code, service_factory, gateway_scope
):
    calls = []

    def handler(request):
        calls.append(request)
        raise kind("untrusted-provider-message " + FAKE_KEY, request=request)

    service = service_factory(handler)
    with pytest.raises(ModelError) as error:
        service.propose("净额", gateway_scope, REFERENCE_DATE)
    assert error.value.code == code
    assert len(calls) == 1
    assert service.ledger.settlements[0][1]["actual_micro"] is None
    assert error.value.details == {"model_call_id": str(CALL_ID), "execution_uncertain": True}
    assert FAKE_KEY not in str(error.value.public())


def test_slow_drip_response_hits_total_deadline_and_keeps_reservation(
    monkeypatch, service_factory, gateway_scope
):
    monkeypatch.setattr(provider, "REQUEST_TIMEOUT_SECONDS", 0.1)
    progress = {"requests": 0, "chunks": 0, "closed": False}

    class SlowDrip(httpx2.AsyncByteStream):
        async def __aiter__(self):
            # Each individual read is comfortably faster than the read timeout.
            # Only the overall deadline can interrupt this never-finished body.
            for _ in range(200):
                await anyio.sleep(0.01)
                progress["chunks"] += 1
                yield b" "

        async def aclose(self):
            progress["closed"] = True

    async def handler(request):
        progress["requests"] += 1
        return httpx2.Response(200, stream=SlowDrip())

    service = service_factory(handler)
    with pytest.raises(ModelError) as error:
        service.propose("净额", gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_timeout"
    assert error.value.status == 504
    assert progress["requests"] == 1
    assert progress["chunks"] >= 1
    assert progress["closed"]
    assert service.ledger.settlements[0][1]["actual_micro"] is None
    assert service.ledger.settlements[0][1]["code"] == "model_timeout"


@pytest.mark.parametrize(
    "body,code,actual",
    [
        (envelope("not-json " + FAKE_KEY), "model_invalid_proposal", 180),
        (envelope(finish="length"), "model_incomplete", 180),
        (envelope(output={}), "model_invalid_response", 180),
        (
            envelope(inputs=INPUT_RESERVATION + 1),
            "usage_overrun",
            cost_micro(INPUT_RESERVATION + 1, 50),
        ),
        (
            envelope(outputs=MAX_OUTPUT_TOKENS + 1),
            "usage_overrun",
            cost_micro(100, MAX_OUTPUT_TOKENS + 1),
        ),
        (envelope(inputs=True), "model_invalid_response", None),
        (envelope(inputs=-1), "model_invalid_response", None),
        (envelope(outputs="50"), "model_invalid_response", None),
        (envelope(inputs=2_000_001), "model_invalid_response", None),
        (envelope(usage={}), "model_invalid_response", None),
    ],
)
def test_bad_outputs_are_never_delivered_and_known_usage_is_still_billed(
    body, code, actual, service_factory, gateway_scope
):
    service = service_factory(lambda request: httpx2.Response(200, json=body))
    with pytest.raises(ModelError) as error:
        service.propose("净额", gateway_scope, REFERENCE_DATE)
    assert error.value.code == code
    assert len(service.ledger.reservations) == len(service.ledger.settlements) == 1
    assert service.ledger.settlements[0][1]["actual_micro"] == actual
    assert service.ledger.settlements[0][1]["code"] == code
    assert error.value.details == {
        "model_call_id": str(CALL_ID),
        "execution_uncertain": actual is None,
    }
    assert FAKE_KEY not in str(error.value.public())


def test_giant_body_is_bounded_before_envelope_parse(service_factory, gateway_scope):
    service = service_factory(lambda request: httpx2.Response(200, content=b"x" * 262145))
    with pytest.raises(ModelError) as error:
        service.propose("净额", gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_response_limit"
    assert service.ledger.settlements[0][1]["actual_micro"] is None


def test_settlement_failure_blocks_delivery_and_preserves_sanitized_error(
    service_factory, gateway_scope
):
    service = service_factory(lambda request: httpx2.Response(200, json=envelope()))

    def fail(*args, **kwargs):
        raise RuntimeError(FAKE_KEY)

    service.ledger.settle = fail
    with pytest.raises(ModelError) as error:
        service.propose("净额", gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_budget_unavailable"
    assert error.value.details == {"model_call_id": str(CALL_ID), "execution_uncertain": True}
    assert FAKE_KEY not in str(error.value.public())


def test_invalid_provider_request_id_is_not_persisted(service_factory, gateway_scope):
    service = service_factory(
        lambda request: httpx2.Response(200, json=envelope(request_id="unsafe:" + FAKE_KEY))
    )
    result = service.propose("净额", gateway_scope, REFERENCE_DATE)
    assert result["receipt"]["provider_request_id"] is None
    assert service.ledger.settlements[0][1]["provider_request_id"] is None


@pytest.mark.parametrize(
    "inputs,outputs,expected",
    [
        (0, 0, 0),
        (1, 1, 3),
        (128000, 2048, 106496),
        (128001, 1, 307223),
        (256001, 1, 1228853),
    ],
)
def test_price_tiers_round_up_in_integer_micro_cny(inputs, outputs, expected):
    assert cost_micro(inputs, outputs) == expected


@pytest.mark.parametrize(
    "inputs,outputs", [(True, 1), (1, False), (-1, 0), (1, 2_000_001), (1.0, 1)]
)
def test_usage_rejects_boolean_negative_float_or_out_of_bounds(inputs, outputs):
    with pytest.raises(ModelError) as error:
        cost_micro(inputs, outputs)
    assert error.value.code == "model_invalid_usage"


def target_request(**changes):
    return intent_proposal()["query"] | changes


def test_default_prompt_retains_legacy_sql_contract_and_has_no_target_fields(gateway_scope):
    default = request_body("2026年9月按渠道净销售额", gateway_scope, REFERENCE_DATE, "sql")
    explicit_none = request_body(
        "2026年9月按渠道净销售额", gateway_scope, REFERENCE_DATE, "sql", expected_query=None
    )
    assert default == explicit_none
    system = default["input"]["messages"][0]["content"]
    user = json.loads(default["input"]["messages"][1]["content"])
    assert "按渠道净额SQL输出channel_id和net_cents" in system
    assert "trusted_target_query" not in system
    assert not {"trusted_target_query", "required_output_columns", "result_units"} & user.keys()
    assert user["schema"]["properties"]["query"] == {"type": "null"}


@pytest.mark.parametrize("format", ["model", "object", "json"])
def test_internal_target_is_revalidated_normalized_and_has_exact_column_order(
    format, gateway_scope
):
    target = target_request(
        metrics=["净销售额", "支付商品金额"],
        group_by=["region", "channel"],
        filters=[{"dimension": "channel", "values": ["store", "online", "online"]}],
    )
    if format == "model":
        target = QueryRequest.model_validate(target)
    elif format == "json":
        target = json.dumps(target, ensure_ascii=False)
    body = request_body(
        "已确认经营分析", gateway_scope, REFERENCE_DATE, "sql", expected_query=target
    )
    system = body["input"]["messages"][0]["content"]
    user = json.loads(body["input"]["messages"][1]["content"])
    assert user["trusted_target_query"]["metrics"] == ["net_sales", "paid_amount"]
    assert user["trusted_target_query"]["filters"][0]["values"] == ["online", "store"]
    assert user["required_output_columns"] == ["region", "channel", "net_sales", "paid_amount"]
    assert "按渠道净额SQL输出channel_id和net_cents" not in system
    assert "维度ID精确别名channel、region、category" in system
    assert "指标列使用指标ID精确别名" in system
    assert user["time_boundaries"] == {
        "closure": "left_closed_right_open",
        "business_timezone": "Asia/Shanghai",
    }
    assert len(json.dumps(body, ensure_ascii=False).encode()) <= MAX_BODY_BYTES


def test_target_units_match_catalog_and_semantic_precision_for_all_metric_types(gateway_scope):
    metrics = [metric.id for metric in load_catalog().metrics]
    target = target_request(
        metrics=metrics,
        group_by=["channel"],
        comparison={
            "basis": "previous_period",
            "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
        },
    )
    body = request_body(
        "已确认全部指标", gateway_scope, REFERENCE_DATE, "sql", expected_query=target
    )
    user = json.loads(body["input"]["messages"][1]["content"])
    units = user["result_units"]
    assert user["required_output_columns"] == ["channel", *metrics]
    assert set(units) == set(metrics)
    for name in ("paid_amount", "refund_amount", "net_sales", "net_sales_change"):
        assert units[name]["unit"] == "CNY_cent"
        assert units[name]["representation"] == "integer"
        assert units[name]["scale"] == 0
    assert units["paid_order_count"]["unit"] == "orders"
    assert units["paid_order_count"]["representation"] == "integer"
    assert units["paid_aov"]["unit"] == "CNY"
    assert units["paid_aov"]["scale"] == 2
    for name in ("net_sales_growth", "net_sales_contribution"):
        assert units[name]["unit"] == "ratio"
        assert units[name]["scale"] == 6
        assert units[name]["rounding"] == "ROUND_HALF_UP"
    assert fraction(1, 3) == "0.333333"
    assert fraction(2, 3) == "0.666667"


def test_target_prompt_does_not_forward_trusted_identity_or_mandatory_filter_values(gateway_scope):
    private_scope = gateway_scope.model_copy(
        update={
            "principal_id": "private-target-principal",
            "org_id": "private-target-organization",
            "label": "私有目标组织",
            "mandatory_filters": (
                DimensionFilter(dimension="region", values=("private-target-east",)),
            ),
        }
    )
    body = request_body(
        "2026年9月按渠道净销售额",
        private_scope,
        REFERENCE_DATE,
        "sql",
        expected_query=target_request(group_by=["channel"]),
    )
    encoded = json.dumps(body, ensure_ascii=False)
    user = json.loads(body["input"]["messages"][1]["content"])
    assert not {"scope", "org_id", "principal_id", "mandatory_filters"} & user.keys()
    for value in (
        private_scope.principal_id,
        private_scope.org_id,
        private_scope.label,
        "private-target-east",
        FAKE_KEY,
    ):
        assert value not in encoded


@pytest.mark.parametrize(
    "target",
    [
        {},
        [],
        "not-json " + FAKE_KEY,
        '{"catalog_version":"first","catalog_version":"second"}',
        target_request(org_id=FAKE_KEY),
        target_request(catalog_version="unpublished-metrics-9.0"),
        target_request(metrics=["private_profit"]),
        target_request(metrics=["销售额"]),
        target_request(metrics=["net_sales", "净销售额"]),
        target_request(metrics=["net_sales_growth"]),
        target_request(
            period={"kind": "calendar_month", "start": "2026-09-02", "end": "2026-10-01"}
        ),
        QueryRequest.model_validate(target_request()).model_copy(
            update={"group_by": ("customer",)}
        ),
    ],
)
def test_invalid_internal_target_never_reserves_or_contacts_provider(
    target, service_factory, gateway_scope
):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(200, json=envelope())

    service = service_factory(handler)
    with pytest.raises(ModelError) as error:
        service.propose("经营分析", gateway_scope, REFERENCE_DATE, "sql", expected_query=target)
    assert error.value.code == "model_invalid_target"
    assert FAKE_KEY not in str(error.value.public())
    assert not calls
    assert not service.ledger.reservations
    assert not service.ledger.settlements


@pytest.mark.parametrize("mode", ["intent", "unknown"])
def test_target_is_only_allowed_for_internal_sql_mode(mode, service_factory, gateway_scope):
    calls = []
    service = service_factory(lambda request: calls.append(request))
    with pytest.raises(ModelError) as error:
        service.propose(
            "经营分析", gateway_scope, REFERENCE_DATE, mode, expected_query=target_request()
        )
    assert error.value.code == "model_invalid_request"
    assert not calls
    assert not service.ledger.reservations


@pytest.mark.parametrize("change", ["dimension", "mandatory_filter", "metrics"])
def test_target_rechecks_current_scope_before_dispatch(change, service_factory, gateway_scope):
    target = target_request(group_by=["region"])
    scope = gateway_scope
    code = "model_invalid_target"
    if change == "dimension":
        scope = scope.model_copy(update={"dimension_ids": frozenset({"channel"})})
    elif change == "metrics":
        scope = scope.model_copy(update={"metric_ids": frozenset({"paid_amount"})})
        code = "sql_access_not_granted"
    else:
        scope = scope.model_copy(
            update={"mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),)}
        )
        target["filters"] = [{"dimension": "region", "values": ["west"]}]
    calls = []
    service = service_factory(lambda request: calls.append(request))
    with pytest.raises(ModelError) as error:
        service.propose("经营分析", scope, REFERENCE_DATE, "sql", expected_query=target)
    assert error.value.code == code
    assert not calls
    assert not service.ledger.reservations


def test_target_context_is_included_in_complete_request_byte_budget(
    monkeypatch, service_factory, gateway_scope
):
    # Keep the target semantically valid; the whole request, including its trusted
    # target context, must still obey the request-size guard.
    target = target_request(filters=[{"dimension": "region", "values": ["east"]}])
    base = request_body("经营分析", gateway_scope, REFERENCE_DATE, "sql")
    monkeypatch.setattr(
        contracts, "MAX_BODY_BYTES", len(json.dumps(base, ensure_ascii=False).encode("utf-8")) + 1
    )
    calls = []
    service = service_factory(lambda request: calls.append(request))
    with pytest.raises(ModelError) as error:
        service.propose("经营分析", gateway_scope, REFERENCE_DATE, "sql", expected_query=target)
    assert error.value.code == "model_input_limit"
    assert not calls
    assert not service.ledger.reservations


def test_target_service_forwards_normalized_context_and_keeps_local_sql_validation(
    service_factory, gateway_scope
):
    sql = CHANNEL_NET_SQL.replace(
        "\nSELECT channel_id,", "\nSELECT channel_id AS channel,"
    ).replace("AS net_cents", "AS net_sales")
    requests = []

    def handler(request):
        requests.append(json.loads(request.content))
        return httpx2.Response(200, json=envelope(json.dumps(intent_proposal(query=None, sql=sql))))

    service = service_factory(handler)
    target = QueryRequest.model_validate(target_request(group_by=["channel"]))
    result = service.propose(
        "已确认渠道净额", gateway_scope, REFERENCE_DATE, "sql", expected_query=target
    )
    user = json.loads(requests[0]["input"]["messages"][1]["content"])
    assert user["required_output_columns"] == ["channel", "net_sales"]
    assert user["trusted_target_query"]["metrics"] == ["net_sales"]
    assert service.profile["prompt_version"] == "datapilot-proposal-v5"
    assert result["validation"]["cost_checked"] is False
    assert result["proposal"]["sql"] == sql
    assert result["execution_status"] == "proposed_not_executed"
    assert service.ledger.settlements[0][1]["actual_micro"] == 180


def test_target_request_does_not_turn_off_gateway_denial(service_factory, gateway_scope):
    malicious = intent_proposal(query=None, sql="SELECT pg_sleep(5) FROM retail.metric_events")
    service = service_factory(
        lambda request: httpx2.Response(200, json=envelope(json.dumps(malicious)))
    )
    with pytest.raises(ModelError) as error:
        service.propose(
            "已确认净额", gateway_scope, REFERENCE_DATE, "sql", expected_query=target_request()
        )
    assert error.value.code == "model_invalid_proposal"
    assert service.ledger.settlements[0][1]["actual_micro"] == 180


@pytest.mark.parametrize("kind", ["model_key", "semantic_token"])
def test_known_credentials_in_internal_target_filters_are_not_sent(
    kind, tmp_path, service_factory, gateway_scope
):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(200, json=envelope())

    service = service_factory(handler)
    credential = FAKE_KEY
    if kind == "semantic_token":
        # Both quotes and a backslash prove that inspecting escaped JSON alone
        # cannot replace comparing the decoded string leaves.
        credential = 'fake-local-semantic-"\\token-' + "t" * 32
        private_access = tmp_path / "secrets/semantic-access-test.json"
        private_access.write_text(
            json.dumps(
                {
                    "principals": [
                        {"token": credential, "scope": gateway_scope.model_dump(mode="json")}
                    ]
                }
            ),
            encoding="utf-8",
        )
        service.settings.semantic_access_file = private_access
    target = target_request(filters=[{"dimension": "channel", "values": [credential]}])
    question = "2026年9月指定渠道净销售额"
    assert credential not in question
    with pytest.raises(ModelError) as error:
        service.propose(question, gateway_scope, REFERENCE_DATE, "sql", expected_query=target)
    assert error.value.code == "model_invalid_target"
    assert credential not in str(error.value.public())
    assert not calls
    assert not service.ledger.reservations
    assert not service.ledger.settlements


def test_own_malformed_request_envelope_fails_guard_before_dispatch(
    monkeypatch, service_factory, gateway_scope
):
    monkeypatch.setattr(
        provider,
        "request_body",
        lambda *args, **kwargs: {
            "input": {
                "messages": [
                    {"role": "system", "content": "rules"},
                    {"role": "user", "content": "broken-own-json " + FAKE_KEY},
                ]
            }
        },
    )
    calls = []
    service = service_factory(lambda request: calls.append(request))
    with pytest.raises(ModelError) as error:
        service.propose("经营分析", gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_invalid_request"
    assert FAKE_KEY not in str(error.value.public())
    assert not calls
    assert not service.ledger.reservations


@pytest.mark.parametrize("role", ["admin", "owner", "ingest", "reader", "app"])
@pytest.mark.parametrize("location", ["question", "target_filter"])
def test_local_database_role_passwords_are_never_sent(
    role, location, tmp_path, service_factory, gateway_scope
):
    calls = []
    service = service_factory(lambda request: calls.append(request))
    passwords = {
        name: "fake-local-" + name + "-password-" + "x" * 40
        for name in ("admin", "owner", "ingest", "reader", "app")
    }
    local_db = tmp_path / "secrets/db-local.json"
    local_db.write_text(json.dumps({"port": 55433, "passwords": passwords}), encoding="utf-8")
    question = "2026年9月按渠道净销售额"
    target = target_request()
    if location == "question":
        question += " " + passwords[role]
    else:
        target["filters"] = [{"dimension": "channel", "values": [passwords[role]]}]
    with pytest.raises(ModelError) as error:
        service.propose(question, gateway_scope, REFERENCE_DATE, "sql", expected_query=target)
    assert error.value.code == (
        "model_sensitive_input" if location == "question" else "model_invalid_target"
    )
    assert all(value not in str(error.value.public()) for value in passwords.values())
    assert not calls
    assert not service.ledger.reservations
    assert not service.ledger.settlements


def test_corrupt_local_database_credential_record_fails_closed(
    tmp_path, service_factory, gateway_scope
):
    calls = []
    service = service_factory(lambda request: calls.append(request))
    (tmp_path / "secrets/db-local.json").write_text(FAKE_KEY, encoding="utf-8")
    with pytest.raises(ModelError) as error:
        service.propose("经营分析", gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_not_configured"
    assert FAKE_KEY not in str(error.value.public())
    assert not calls
    assert not service.ledger.reservations


def test_local_database_credential_escape_is_rejected_before_reading(
    monkeypatch, tmp_path, service_factory, gateway_scope
):
    calls = []
    service = service_factory(lambda request: calls.append(request))
    local_db = tmp_path / "secrets/db-local.json"
    actual_resolve = Path.resolve

    def escaped_resolve(path, *args, **kwargs):
        if path == local_db:
            return tmp_path.parent / "outside-project-db-local.json"
        return actual_resolve(path, *args, **kwargs)

    def forbidden_read(settings):
        pytest.fail("escaped credential record must not be read")

    monkeypatch.setattr(Path, "resolve", escaped_resolve)
    monkeypatch.setattr(provider, "credentials", forbidden_read)
    with pytest.raises(ModelError) as error:
        service.propose("经营分析", gateway_scope, REFERENCE_DATE)
    assert error.value.code == "model_not_configured"
    assert not calls
    assert not service.ledger.reservations
