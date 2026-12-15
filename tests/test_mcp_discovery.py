"""Verify the pinned discovery adapter against the real SDK without a transport."""

from copy import deepcopy
from unittest.mock import Mock

import anyio
import pytest
from mcp import MCPError
from mcp.client import session as sdk_session
from mcp.client.session import ClientSession
from mcp_types import (
    CLIENT_CAPABILITIES_META_KEY,
    CLIENT_INFO_META_KEY,
    CONNECTION_CLOSED,
    METHOD_NOT_FOUND,
    PROTOCOL_VERSION_META_KEY,
    REQUEST_TIMEOUT,
    SERVER_INFO_META_KEY,
    UNSUPPORTED_PROTOCOL_VERSION,
    DiscoverResult,
    Implementation,
)
from pydantic import ValidationError

from datapilot.mcp_client.discovery import discover_once

VERSION = "2026-07-28"
RAW_DISCOVERY = {
    "_meta": {SERVER_INFO_META_KEY: {"name": "datapilot-database", "version": "0.1.0"}},
    "supportedVersions": [VERSION],
    "capabilities": {"tools": {"listChanged": False}},
    "ttlMs": 1500,
    "cacheScope": "private",
    "instructions": "Synthetic discovery response",
}


class CapturingDispatcher:
    def __init__(self, result=None, error=None):
        self.result = deepcopy(RAW_DISCOVERY if result is None else result)
        self.error = error
        self.calls = []

    async def send_raw_request(self, method, params, options):
        self.calls.append(deepcopy((method, params, options)))
        if self.error is not None:
            raise self.error
        return self.result


async def unused_callback(*args):
    pytest.fail("A discovery request must not invoke application callbacks")


def session_for(dispatcher, *, timeout=3.75):
    return ClientSession(
        dispatcher=dispatcher,
        read_timeout_seconds=timeout,
        client_info=Implementation(
            name="datapilot-discovery-unit",
            version="0.1.0",
            title="Discovery adapter test",
            website_url="https://example.invalid/discovery-unit",
        ),
        sampling_callback=unused_callback,
        elicitation_callback=unused_callback,
        list_roots_callback=unused_callback,
        extensions={"example.invalid/discovery-unit": {"enabled": True}},
    )


def test_discovery_envelope_matches_real_sdk_with_only_explicit_timeout_changed():
    async def run():
        baseline_dispatcher = CapturingDispatcher()
        adapted_dispatcher = CapturingDispatcher()
        baseline = session_for(baseline_dispatcher)
        adapted = session_for(adapted_dispatcher)
        baseline_result = await baseline.send_discover(VERSION)
        result = await discover_once(adapted)
        assert len(baseline_dispatcher.calls) == len(adapted_dispatcher.calls) == 1
        original_method, original_params, original_options = baseline_dispatcher.calls[0]
        method, params, options = adapted_dispatcher.calls[0]
        assert method == original_method == "server/discover"
        assert params == original_params
        assert options == original_options | {"timeout": 45}
        assert original_options["timeout"] == 10
        assert options["cancel_on_abandon"] is False
        # The actual SDK generated this nontrivial client stamp and capability advertisement.
        meta = params["_meta"]
        assert meta[PROTOCOL_VERSION_META_KEY] == VERSION
        assert meta[CLIENT_INFO_META_KEY]["websiteUrl"] == (
            "https://example.invalid/discovery-unit"
        )
        assert meta[CLIENT_CAPABILITIES_META_KEY]["roots"] == {"listChanged": True}
        assert "sampling" in meta[CLIENT_CAPABILITIES_META_KEY]
        assert "elicitation" in meta[CLIENT_CAPABILITIES_META_KEY]
        assert meta[CLIENT_CAPABILITIES_META_KEY]["extensions"] == {
            "example.invalid/discovery-unit": {"enabled": True}
        }
        assert result == DiscoverResult.model_validate(baseline_result)
        assert (
            adapted._session_read_timeout_seconds == baseline._session_read_timeout_seconds == 3.75
        )
        assert sdk_session.DISCOVER_TIMEOUT_SECONDS == 10

    anyio.run(run)


def test_discovery_returns_typed_result_without_adopting_or_negotiating_session(monkeypatch):
    async def run():
        dispatcher = CapturingDispatcher()
        session = session_for(dispatcher, timeout=20)
        adopt = Mock(wraps=session.adopt)
        monkeypatch.setattr(session, "adopt", adopt)
        result = await discover_once(session)
        assert type(result) is DiscoverResult
        assert result.supported_versions == [VERSION]
        assert result.capabilities.tools.list_changed is False
        assert result.ttl_ms == 1500
        assert result.cache_scope == "private"
        assert result.instructions == RAW_DISCOVERY["instructions"]
        assert session._negotiated_version is None
        assert session._discover_result is None
        assert session._initialize_result is None
        adopt.assert_not_called()
        # The owner can adopt the typed result after checking the peer contract.
        session.adopt(result)
        adopt.assert_called_once_with(result)
        assert session._negotiated_version == VERSION
        assert session._discover_result is result
        assert session._session_read_timeout_seconds == 20

    anyio.run(run)


@pytest.mark.parametrize("ttl", [-1, -0.5, -1000000])
def test_discovery_normalizes_negative_ttl_like_sdk_before_typed_validation(ttl):
    async def run():
        baseline_dispatcher = CapturingDispatcher(RAW_DISCOVERY | {"ttlMs": ttl})
        dispatcher = CapturingDispatcher(RAW_DISCOVERY | {"ttlMs": ttl})
        baseline = await session_for(baseline_dispatcher).send_discover(VERSION)
        result = await discover_once(session_for(dispatcher))
        assert result.ttl_ms == baseline["ttlMs"] == 0
        assert result == DiscoverResult.model_validate(baseline)
        assert len(dispatcher.calls) == 1
        # The adapter need not alter the transport-owned reply to perform normalization.
        assert dispatcher.result["ttlMs"] == ttl

    anyio.run(run)


@pytest.mark.parametrize("ttl", [0, 7, 1500])
def test_discovery_preserves_nonnegative_ttl(ttl):
    async def run():
        dispatcher = CapturingDispatcher(RAW_DISCOVERY | {"ttlMs": ttl})
        result = await discover_once(session_for(dispatcher))
        assert result.ttl_ms == ttl
        assert len(dispatcher.calls) == 1

    anyio.run(run)


@pytest.mark.parametrize(
    "result",
    [
        {},
        {"supportedVersions": [VERSION]},
        {"capabilities": {}},
        RAW_DISCOVERY | {"supportedVersions": None},
        RAW_DISCOVERY | {"supportedVersions": VERSION},
        RAW_DISCOVERY | {"capabilities": "invalid"},
        RAW_DISCOVERY | {"ttlMs": "invalid"},
        RAW_DISCOVERY | {"ttlMs": 1.5},
        RAW_DISCOVERY | {"cacheScope": "invalid"},
    ],
)
def test_discovery_rejects_malformed_typed_result_without_retry_or_adoption(result, monkeypatch):
    async def run():
        dispatcher = CapturingDispatcher(result)
        session = session_for(dispatcher)
        adopt = Mock(side_effect=AssertionError("adapter must not adopt"))
        monkeypatch.setattr(session, "adopt", adopt)
        with pytest.raises(ValidationError):
            await discover_once(session)
        assert len(dispatcher.calls) == 1
        adopt.assert_not_called()
        assert session._negotiated_version is None

    anyio.run(run)


@pytest.mark.parametrize(
    "code", [REQUEST_TIMEOUT, METHOD_NOT_FOUND, UNSUPPORTED_PROTOCOL_VERSION, CONNECTION_CLOSED]
)
def test_discovery_propagates_mcp_errors_once_for_owner_classification(code, monkeypatch):
    async def run():
        error = MCPError(code, "Synthetic private transport diagnostic")
        dispatcher = CapturingDispatcher(error=error)
        session = session_for(dispatcher)
        adopt = Mock(side_effect=AssertionError("adapter must not adopt"))
        monkeypatch.setattr(session, "adopt", adopt)
        with pytest.raises(MCPError) as caught:
            await discover_once(session)
        assert caught.value is error
        assert caught.value.code == code
        assert len(dispatcher.calls) == 1
        assert dispatcher.calls[0][0] == "server/discover"
        adopt.assert_not_called()
        assert session._session_read_timeout_seconds == 3.75
        assert sdk_session.DISCOVER_TIMEOUT_SECONDS == 10

    anyio.run(run)


@pytest.mark.parametrize("installed", ["2.3.1", "3.0.0", "2.3.0+unverified"])
def test_discovery_rejects_unverified_sdk_version_before_building_or_sending(
    installed, monkeypatch
):
    async def run():
        dispatcher = CapturingDispatcher()
        session = session_for(dispatcher)
        guard = Mock(side_effect=AssertionError("version guard must run first"))
        monkeypatch.setattr(session, "_build_capabilities", guard)
        monkeypatch.setattr(session, "adopt", guard)
        version = Mock(return_value=installed)
        monkeypatch.setattr("datapilot.mcp_client.discovery.version", version)
        with pytest.raises(RuntimeError, match="requires the verified SDK version"):
            await discover_once(session)
        version.assert_called_once_with("mcp")
        assert dispatcher.calls == []
        guard.assert_not_called()
        assert session._session_read_timeout_seconds == 3.75
        assert sdk_session.DISCOVER_TIMEOUT_SECONDS == 10

    anyio.run(run)
