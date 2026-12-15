"""Trusted dimension-value metadata reaches model contracts without paid calls."""

import json
from datetime import date

import pytest
from test_planning import Harness, decision, task

from datapilot.model.contracts import (
    DIMENSION_VALUE_RULES,
    MAX_BODY_BYTES,
    MODEL,
    PRICE_VERSION,
    PROMPT_VERSION,
    parse_proposal,
    request_body,
)
from datapilot.model.errors import ModelError
from datapilot.model.planning import PLAN_PROMPT_VERSION, planning_body
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.dimension_values import public_dimension_values
from datapilot.semantic.models import DimensionFilter

REFERENCE_DATE = date(2026, 10, 23)


@pytest.mark.parametrize("mode", ["intent", "sql"])
def test_proposal_metadata_uses_the_same_pinned_value_registry_as_public_catalog(
    gateway_scope, mode
):
    body = request_body("2026年9月华东净销售额", gateway_scope, REFERENCE_DATE, mode)
    user = json.loads(body["input"]["messages"][1]["content"])
    actual = user["authorized_catalog"]["dimension_values"]
    assert actual == public_dimension_values(gateway_scope, load_catalog())
    assert actual["registry_version"] == "retail-dimension-values-1.0.0"
    assert len(actual["registry_sha256"]) == 64
    assert user["authorized_catalog"]["version"] == "retail-metrics-1.0.0"
    assert user["authorized_catalog"]["sha256"] == (
        "0606ad0088ab4e2cf38f4e2d8bd7195d9f322b96b7c8982d23151baebfafc632"
    )
    assert actual["input_policy"] == "exact_id_or_unique_label"
    regions = next(item["values"] for item in actual["dimensions"] if item["id"] == "region")
    assert {"id": "east", "label": "华东"} in regions
    assert DIMENSION_VALUE_RULES in body["input"]["messages"][0]["content"]
    assert "未收录或对应多个id时返回clarify" in DIMENSION_VALUE_RULES
    assert len(json.dumps(body, ensure_ascii=False).encode("utf-8")) <= MAX_BODY_BYTES


@pytest.mark.parametrize("phase", ["initial", "review"])
def test_planning_prompt_keeps_registry_and_canonical_value_policy(gateway_scope, phase):
    body = planning_body(
        "2026年9月华东按渠道净销售额",
        gateway_scope,
        REFERENCE_DATE,
        {"phase": phase, "approved_steps": [], "observations": []},
    )
    user = json.loads(body["input"]["messages"][1]["content"])
    assert user["authorized_catalog"]["dimension_values"] == public_dimension_values(
        gateway_scope, load_catalog()
    )
    assert DIMENSION_VALUE_RULES in body["input"]["messages"][0]["content"]
    assert user["schema"]["title"] == "PlanDecision"
    assert len(json.dumps(body, ensure_ascii=False).encode("utf-8")) <= MAX_BODY_BYTES


def test_model_value_metadata_is_cropped_to_authorized_dimension_and_mandatory_values(
    gateway_scope,
):
    scope = gateway_scope.model_copy(
        update={
            "dimension_ids": frozenset({"region"}),
            "mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),),
            "principal_id": "private-principal-marker",
            "org_id": "private-org-marker",
            "label": "private-label-marker",
        }
    )
    body = request_body("2026年9月华东净销售额", scope, REFERENCE_DATE, "intent")
    user = json.loads(body["input"]["messages"][1]["content"])
    values = user["authorized_catalog"]["dimension_values"]
    assert values == public_dimension_values(scope, load_catalog())
    assert values["dimensions"] == [{"id": "region", "values": [{"id": "east", "label": "华东"}]}]
    encoded = json.dumps(body, ensure_ascii=False)
    for private in (scope.principal_id, scope.org_id, scope.label):
        assert private not in encoded


def test_dimension_value_change_has_new_prompt_profiles_with_same_model_and_price():
    assert PROMPT_VERSION == "datapilot-proposal-v5"
    assert PLAN_PROMPT_VERSION == "datapilot-task-plan-v11"
    assert MODEL == "qwen-plus-2025-12-01"
    assert PRICE_VERSION == "beijing-qwen-plus-2025-12-01-2026-10-23"


@pytest.mark.parametrize("value,expected", [("华东", "east"), ("east", "east")])
def test_model_intent_validation_returns_canonical_filter_without_requiring_id_guess(
    gateway_scope, value, expected
):
    proposal = {
        "outcome": "ready",
        "sql": None,
        "clarification": None,
        "query": {
            "catalog_version": "retail-metrics-1.0.0",
            "metrics": ["net_sales"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "filters": [{"dimension": "region", "values": [value]}],
        },
    }
    _, validation = parse_proposal(json.dumps(proposal), gateway_scope, "intent")
    assert validation["execution_status"] == "planned_not_executed"
    assert validation["selection"]["filters"] == [{"dimension": "region", "values": [expected]}]
    proposal["query"]["filters"][0]["values"] = ["unlisted-region-marker"]
    with pytest.raises(ModelError) as caught:
        parse_proposal(json.dumps(proposal), gateway_scope, "intent")
    assert caught.value.code == "model_invalid_proposal"
    assert "unlisted-region-marker" not in str(caught.value.public())


def test_real_planning_workflow_persists_canonical_value_after_model_label(gateway_scope):
    # Run the production LangGraph and journal payload serializer with free,
    # deterministic model/tool peers. This checks orchestration persistence;
    # database numerical correctness belongs to the PostgreSQL verification.
    proposed = task(grouped=True)
    proposed["request"]["filters"] = [{"dimension": "region", "values": ["华东"]}]
    harness = Harness(gateway_scope, [decision(proposed), decision(outcome="complete")])
    result = harness.run()
    assert result["status"] == "completed", result["error"]
    expected = [{"dimension": "region", "values": ["east"]}]
    assert proposed["request"]["filters"] == [{"dimension": "region", "values": ["华东"]}]
    assert result["plan"][0]["request"]["filters"] == expected
    assert harness.model.calls[1]["context"]["approved_steps"][0]["request"]["filters"] == expected
    requests = [arguments["request"] for _, arguments in harness.gateways[0].calls]
    assert len(requests) == 2 and all(request["filters"] == expected for request in requests)
    assert harness.journal.finished == [result]
    assert harness.journal.finished[0]["plan"][0]["request"]["filters"] == expected
