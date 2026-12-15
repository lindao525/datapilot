import pytest


def pytest_addoption(parser):
    parser.addoption(
        "--require-postgres",
        action="store_true",
        help="Fail instead of skipping unavailable PostgreSQL integration checks",
    )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Redact local DB credentials before terminal and JUnit reporters receive failures."""
    import json
    from pathlib import Path

    outcome = yield
    report = outcome.get_result()
    secret_root = Path(__file__).resolve().parents[1] / "data/secrets"
    passwords = []
    db_file = secret_root / "db-local.json"
    if db_file.exists():
        passwords.extend(json.loads(db_file.read_text(encoding="utf-8"))["passwords"].values())
    access_file = secret_root / "semantic-access.json"
    if access_file.exists():
        passwords.extend(
            item["token"]
            for item in json.loads(access_file.read_text(encoding="utf-8"))["principals"]
        )
    model_file = secret_root / "model-local.json"
    if model_file.exists():
        passwords.append(json.loads(model_file.read_text(encoding="utf-8"))["api_key"])
    recovery_file = secret_root / "recovery.key"
    if recovery_file.exists():
        passwords.append(recovery_file.read_text(encoding="ascii"))
    for name in ("redis-password.txt", "redis-ops-password.txt"):
        path = secret_root / name
        if path.exists():
            passwords.append(path.read_text(encoding="ascii"))
    for name in (
        "redis-cache-password.txt",
        "redis-governance-password.txt",
        "redis-runtime-ops-password.txt",
        "query-cache.key",
    ):
        path = secret_root / name
        if path.exists():
            from datapilot.recovery.crypto import _private_path, _read_private

            checked = _private_path(secret_root.parent, name)
            passwords.append(_read_private(checked, limit=128).decode("ascii"))
    # Lesson 19 operator passwords remain private inputs, including on a failed test.
    for path in (secret_root / "identity").glob("temporary-passwords-*.json"):
        record = json.loads(path.read_text(encoding="utf-8"))
        passwords.extend(record.get("temporary_passwords", {}).values())

    def redact(value):
        text = str(value)
        for password in passwords:
            text = text.replace(password, "[REDACTED]")
        return text

    if report.failed:
        report.longrepr = redact(report.longrepr)
    report.sections = [(name, redact(content)) for name, content in report.sections]


@pytest.fixture(autouse=True)
def clear_project_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep developer configuration from changing unit-test behavior."""
    import os

    for key in list(os.environ):
        if key.upper().startswith("DATAPILOT_"):
            monkeypatch.delenv(key)


@pytest.fixture
def gateway_scope():
    from datapilot.semantic.catalog import load_catalog
    from datapilot.semantic.models import TrustedScope

    catalog = load_catalog()
    return TrustedScope(
        principal_id="gateway-reference",
        label="模拟参考组织",
        org_id="org_reference",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(item.id for item in catalog.dimensions),
    )
