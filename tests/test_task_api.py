"""Independent-worker admission boundaries; no database, Redis, or paid model calls."""

import asyncio
from datetime import UTC, date, datetime
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest
from test_analysis_api import BODY, FULL_TOKEN, PARTIAL_TOKEN, QUERY_ID, enable_generation
from test_analysis_api import analysis_api as analysis_api

from datapilot.analysis.plans import TaskInput
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.service import TaskService

BASE = "/api/v1/tasks"
KEY = "4b9d76be-782e-47e6-850c-9c783303429a"
PRIVATE = "private-task-boundary-marker"


@pytest.fixture
def task_api(analysis_api, monkeypatch):
    service = Mock()
    payload = {
        "query_id": QUERY_ID,
        "status": "ready",
        "checkpointed": True,
        "execution": "independent_worker",
        "dispatch": {"status": "pending", "generation": 1},
    }
    for operation in ("start", "resume", "status"):
        setattr(service, operation, AsyncMock(return_value=payload.copy()))
    factory = Mock(return_value=service)
    monkeypatch.setattr("datapilot.api.tasks.TaskService", factory)
    return analysis_api | {"task_service": service, "task_factory": factory}


def send(api, operation, *, headers=None, query_id=QUERY_ID):
    headers = api["full"] if headers is None else headers
    if operation == "start":
        return api["client"].post(BASE, headers=headers | {"Idempotency-Key": KEY}, json=BODY)
    path = f"{BASE}/{query_id}"
    if operation == "resume":
        return api["client"].post(path + "/resume", headers=headers)
    return api["client"].get(path, headers=headers)


@pytest.mark.parametrize("operation", ["start", "resume", "status"])
@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer " + PRIVATE}])
def test_task_authentication_precedes_service(task_api, operation, headers):
    enable_generation(task_api)
    response = send(task_api, operation, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "unauthenticated"
    assert PRIVATE not in response.text
    task_api["task_factory"].assert_not_called()


@pytest.mark.parametrize("key", [None, "", PRIVATE])
def test_task_creation_requires_uuid_idempotency_key(task_api, key):
    enable_generation(task_api)
    headers = task_api["full"]
    if key is not None:
        headers = headers | {"Idempotency-Key": key}
    response = task_api["client"].post(BASE, headers=headers, json=BODY)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert PRIVATE not in response.text
    task_api["task_factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["start", "resume", "status"])
def test_task_endpoints_require_database(task_api, operation):
    task_api["settings"].model_enabled = True
    response = send(task_api, operation)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "platform_database_unavailable"
    task_api["task_factory"].assert_not_called()


@pytest.mark.parametrize("identity", ["full", "partial"])
def test_task_creation_passes_validated_input_and_registered_scope(task_api, identity):
    engine = enable_generation(task_api)
    response = task_api["client"].post(
        BASE + "?org_id=forged&principal_id=forged",
        headers=task_api[identity]
        | {"Idempotency-Key": KEY.upper(), "X-Org-Id": "forged", "X-Role": "admin"},
        json=BODY | {"limits": {"max_model_calls": 3, "admission_seconds": 90}},
    )
    assert response.status_code == 202
    task_api["task_factory"].assert_called_once_with(task_api["settings"], engine)
    task_api["task_service"].start.assert_awaited_once()
    body, scope, key = task_api["task_service"].start.call_args.args
    assert isinstance(body, TaskInput)
    assert body.question == BODY["question"]
    assert body.reference_date == date(2026, 10, 23)
    assert body.mode == "intent"
    assert body.limits.max_model_calls == 3
    assert body.limits.admission_seconds == 90
    assert scope == task_api[identity + "_scope"]
    assert key == UUID(KEY)


@pytest.mark.parametrize(
    "extra",
    [
        {"org_id": PRIVATE},
        {"scope": {"role": "admin"}},
        {"checkpoint": {"state": PRIVATE}},
        {"configurable": {"thread_id": PRIVATE}},
        {"sql": "SELECT " + PRIVATE},
        {"mode": "sql"},
        {"limits": {"max_tool_calls": 13}},
        {"limits": {"max_model_calls": True}},
    ],
)
def test_task_creation_rejects_identity_checkpoint_sql_and_invalid_budget(task_api, extra):
    enable_generation(task_api)
    response = task_api["client"].post(
        BASE,
        headers=task_api["full"] | {"Idempotency-Key": KEY},
        json=BODY | extra,
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert PRIVATE not in response.text
    task_api["task_factory"].assert_not_called()


@pytest.mark.parametrize("body", [None, {}])
def test_task_resume_accepts_absent_or_empty_body(task_api, body):
    enable_generation(task_api)
    response = task_api["client"].post(
        f"{BASE}/{QUERY_ID}/resume",
        headers=task_api["partial"],
        **({} if body is None else {"json": body}),
    )
    assert response.status_code == 202
    task_api["task_service"].resume.assert_awaited_once_with(QUERY_ID, task_api["partial_scope"])


@pytest.mark.parametrize(
    "body",
    [
        {"checkpoint_id": PRIVATE},
        {"thread_id": PRIVATE},
        {"fence": 99},
        {"attempt_id": PRIVATE},
        {"question": PRIVATE},
        {"org_id": PRIVATE},
        {"limits": {"max_tool_calls": 99}},
        [],
    ],
)
def test_task_resume_rejects_external_state_and_new_input(task_api, body):
    enable_generation(task_api)
    response = task_api["client"].post(
        f"{BASE}/{QUERY_ID}/resume", headers=task_api["full"], json=body
    )
    assert response.status_code == 422
    assert PRIVATE not in response.text
    task_api["task_factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["resume", "status"])
def test_task_existing_identifier_is_canonical_and_scope_cannot_be_forged(task_api, operation):
    enable_generation(task_api)
    response = send(
        task_api,
        operation,
        query_id=QUERY_ID.upper(),
        headers=task_api["partial"] | {"X-Org-Id": "org_reference", "X-Role": "admin"},
    )
    assert response.status_code in {200, 202}
    getattr(task_api["task_service"], operation).assert_awaited_once_with(
        QUERY_ID, task_api["partial_scope"]
    )


@pytest.mark.parametrize("operation", ["resume", "status"])
def test_task_invalid_identifier_fails_before_service(task_api, operation):
    enable_generation(task_api)
    response = send(task_api, operation, query_id=PRIVATE)
    assert response.status_code == 422
    assert PRIVATE not in response.text
    task_api["task_factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["start", "resume"])
@pytest.mark.parametrize("status,http_status", [("ready", 202), ("blocked", 409), ("failed", 502)])
def test_task_admission_preserves_response_state_semantics(
    task_api, operation, status, http_status
):
    enable_generation(task_api)
    payload = {"query_id": QUERY_ID, "status": status, "checkpointed": True}
    getattr(task_api["task_service"], operation).return_value = payload
    response = send(task_api, operation)
    assert response.status_code == http_status
    assert response.json() == payload


@pytest.mark.parametrize("operation", ["start", "resume", "status"])
def test_task_unexpected_errors_hide_internal_details(task_api, operation):
    enable_generation(task_api)
    getattr(task_api["task_service"], operation).side_effect = RuntimeError(PRIVATE)
    response = send(task_api, operation)
    assert response.status_code == 500
    for secret in (PRIVATE, FULL_TOKEN, PARTIAL_TOKEN):
        assert secret not in response.text


@pytest.mark.parametrize("operation", ["start", "resume"])
def test_task_disabled_queue_has_explicit_service_error(task_api, operation):
    enable_generation(task_api)
    getattr(task_api["task_service"], operation).side_effect = SemanticError(
        "queue_disabled", "后台任务尚未启用", status=503
    )
    response = send(task_api, operation)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "queue_disabled"


@pytest.mark.parametrize("operation", ["resume", "status"])
def test_task_foreign_scope_has_not_found_semantics(task_api, operation):
    enable_generation(task_api)
    getattr(task_api["task_service"], operation).side_effect = SemanticError(
        "queue_task_not_found", "未找到当前身份可见的后台任务", status=404
    )
    response = send(task_api, operation, headers=task_api["partial"])
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "queue_task_not_found"
    assert "org_reference" not in response.text


class FakeQueueStore:
    """An in-memory admission ledger; executing a graph is deliberately unsupported."""

    def __init__(self):
        self.job = None
        self.scope = None
        self.admissions = []
        self.enqueues = []
        self.epoch = 7

    def data_version(self):
        return self.epoch

    def create_or_get(self, scope, idem, request, binding, sealed, limits, epoch):
        self.admissions.append((scope, idem, request, binding, sealed, limits, epoch))
        created = self.job is None
        if created:
            self.scope = scope
            self.job = {
                "query_id": QUERY_ID,
                "status": "ready",
                "code": "accepted",
                "fence": 0,
                "attempt_id": None,
                "lease_until": None,
                "deadline": datetime(2026, 10, 26, tzinfo=UTC),
                "model_count": 0,
                "tool_count": 0,
                "cost_micro": 0,
                "reserved_micro": 0,
                "idem_sha256": idem,
                "request_sha256": request,
                "binding": binding,
                "binding_sha256": digest(binding),
                "encrypted_body": sealed,
                "data_version": epoch,
            }
        return self.job | {"created": created}

    def get(self, query_id, scope):
        return self.job if query_id == QUERY_ID and scope == self.scope else None

    def status(self, query_id, scope):
        if self.get(query_id, scope) is None:
            return None
        return {"status": "pending", "generation": 1}

    def enqueue_existing(self, query_id, scope):
        assert self.get(query_id, scope) is not None
        self.enqueues.append(query_id)


@pytest.fixture
def admission(analysis_api, monkeypatch):
    settings = analysis_api["settings"]
    settings.queue_enabled = True
    settings.model_enabled = True
    store = FakeQueueStore()
    body = TaskInput.model_validate(BODY)
    vault = Mock(key_id="unit-key")
    vault.seal.return_value = "encrypted-unit-input"
    vault.open.return_value = body.model_dump(mode="json")
    monkeypatch.setattr("datapilot.recovery.service.Vault", Mock(return_value=vault))
    guard = Mock()
    monkeypatch.setattr("datapilot.recovery.service.guard_input", guard)
    journal = Mock()
    journal.read.return_value = None
    monkeypatch.setattr("datapilot.recovery.service.QueryJournal", Mock(return_value=journal))
    model = Mock(side_effect=AssertionError("admission must not call model"))
    monkeypatch.setattr("datapilot.recovery.service.ModelService", model)
    binding = {"graph": "unit-binding", "key_id": vault.key_id}
    service = TaskService(
        settings,
        object(),
        store=store,
        binding_factory=Mock(return_value=binding),
        model_factory=model,
        gateway_factory=Mock(side_effect=AssertionError("admission must not call MCP")),
    )
    service._drive = AsyncMock(side_effect=AssertionError("HTTP admission must not drive graph"))
    return analysis_api | {
        "task_service": service,
        "store": store,
        "body": body,
        "vault": vault,
        "guard": guard,
        "model": model,
        "journal": journal,
    }


def start(admission):
    return asyncio.run(
        admission["task_service"].start(admission["body"], admission["full_scope"], UUID(KEY))
    )


def test_service_start_seals_and_admits_without_executing_graph(admission):
    result = start(admission)
    assert result["status"] == "ready"
    assert result["execution"] == "independent_worker"
    assert result["dispatch"] == {"status": "pending", "generation": 1}
    scope, idem, request, binding, sealed, limits, epoch = admission["store"].admissions[0]
    assert scope == admission["full_scope"]
    assert idem == digest(KEY)
    assert request == digest(admission["body"])
    assert binding == admission["task_service"].binding_factory.return_value
    assert sealed == "encrypted-unit-input"
    assert limits["max_model_calls"] == admission["body"].limits.max_model_calls
    assert epoch == 7
    admission["vault"].seal.assert_called_once()
    admission["guard"].assert_called_once_with(
        admission["body"].model_dump(mode="json"), admission["settings"]
    )
    admission["task_service"]._drive.assert_not_awaited()
    admission["model"].assert_not_called()


def test_service_idempotent_start_never_drives_existing_task(admission):
    first, second = start(admission), start(admission)
    assert first == second
    assert len(admission["store"].admissions) == 2
    admission["task_service"]._drive.assert_not_awaited()
    admission["model"].assert_not_called()


def test_service_resume_validates_binding_and_enqueues_without_execution(admission):
    start(admission)
    admission["store"].job["status"] = "suspended"
    result = asyncio.run(admission["task_service"].resume(QUERY_ID, admission["full_scope"]))
    assert admission["store"].enqueues == [QUERY_ID]
    assert result["execution"] == "independent_worker"
    admission["vault"].open.assert_called_once()
    admission["task_service"]._drive.assert_not_awaited()
    admission["model"].assert_not_called()


@pytest.mark.parametrize(
    "changed,code",
    [
        ("binding", "recovery_binding_changed"),
        ("epoch", "recovery_data_changed"),
        ("blocked", "queue_not_resumable"),
    ],
)
def test_service_resume_refuses_unsafe_requeue(admission, changed, code):
    start(admission)
    if changed == "binding":
        admission["task_service"].binding_factory.return_value = {"graph": "new-version"}
    elif changed == "epoch":
        admission["store"].epoch += 1
    else:
        admission["store"].job["status"] = "blocked"
    with pytest.raises(SemanticError) as error:
        asyncio.run(admission["task_service"].resume(QUERY_ID, admission["full_scope"]))
    assert (error.value.code, error.value.status) == (code, 409)
    assert not admission["store"].enqueues
    admission["task_service"]._drive.assert_not_awaited()


@pytest.mark.parametrize("operation", ["start", "resume"])
def test_service_disabled_queue_fails_before_any_admission(admission, operation):
    admission["settings"].queue_enabled = False
    with pytest.raises(SemanticError) as error:
        if operation == "start":
            start(admission)
        else:
            asyncio.run(admission["task_service"].resume(QUERY_ID, admission["full_scope"]))
    assert (error.value.code, error.value.status) == ("queue_disabled", 503)
    assert not admission["store"].admissions
    assert not admission["store"].enqueues
    admission["guard"].assert_not_called()


def test_service_status_is_visible_with_queue_and_model_disabled(admission):
    start(admission)
    admission["settings"].queue_enabled = False
    admission["settings"].model_enabled = False
    result = asyncio.run(admission["task_service"].status(QUERY_ID, admission["full_scope"]))
    assert result["status"] == "ready"
    assert result["budget"]["model_attempts"] == 0
    assert "encrypted_body" not in result
    assert "binding" not in result
    assert result["dispatch"]["status"] == "pending"


@pytest.mark.parametrize("visibility", ["foreign_scope", "no_dispatch"])
def test_service_status_hides_nonqueue_and_foreign_scope_before_journal_read(admission, visibility):
    start(admission)
    admission["journal"].read.reset_mock()
    scope = admission["partial_scope"]
    if visibility == "no_dispatch":
        scope = admission["full_scope"]
        admission["store"].status = Mock(return_value=None)
    with pytest.raises(SemanticError) as error:
        asyncio.run(admission["task_service"].status(QUERY_ID, scope))
    assert (error.value.code, error.value.status) == ("queue_task_not_found", 404)
    admission["journal"].read.assert_not_called()
