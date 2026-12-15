"""Single-identity, single-owner context. No transparent retry, fallback, or replay."""

import re
from contextlib import AsyncExitStack
from time import monotonic
from uuid import UUID, uuid4

import anyio
from mcp import Client, MCPError
from mcp.client.stdio import stdio_client
from mcp_types import CONNECTION_CLOSED, REQUEST_TIMEOUT, CallToolResult
from pydantic import ValidationError

from datapilot.mcp_client.discovery import DISCOVERY_TIMEOUT_SECONDS, discover_once
from datapilot.mcp_client.models import CallResult
from datapilot.mcp_client.registry import ContractFailure, IdentityFailure, ToolRegistry
from datapilot.observability import current_recorder
from datapilot.semantic.catalog import digest


class ManagedMCPClient:
    def __init__(self, parameters, scope, journal, log_dir, *, call_timeout=20.0, max_calls=50):
        if not 0 < call_timeout <= 20 or type(max_calls) is not int or not 1 <= max_calls <= 50:
            raise ValueError("invalid internal MCP call limits")
        self._parameters, self.scope, self.journal, self.log_dir = (
            parameters,
            scope,
            journal,
            log_dir,
        )
        self.call_timeout, self.max_calls = call_timeout, max_calls
        self.connection_id = str(uuid4())
        self.registry = ToolRegistry()
        self.state, self.failure_code = "new", "connection_not_ready"
        self.cleanup_ok, self._busy, self._calls = True, False, 0
        self.bootstrap_elapsed_ms, self.bootstrap_failure_kind = None, None
        self._stack, self._client, self._stderr = AsyncExitStack(), None, None
        self._received_ids = set()

    async def __aenter__(self):
        if self.state != "new":
            raise RuntimeError("MCP connection contexts are single use")
        self._owner = anyio.get_current_task().id
        self.state = "opening"
        opening_started = monotonic()
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            self._stderr = (self.log_dir / f"mcp-client-{self.connection_id}.stderr.log").open(
                "a", encoding="utf-8"
            )
            # Pin the modern protocol, then explicitly discover once. There is no
            # automatic fallback to initialize or to a different server/identity.
            self._client = await self._stack.enter_async_context(
                Client(
                    stdio_client(self._parameters, errlog=self._stderr),
                    mode="2026-07-28",
                    # Cold Windows process startup includes Python imports before
                    # discovery can reply. Keep a bounded bootstrap wait separate
                    # from the existing per-tool and database query limits.
                    read_timeout_seconds=DISCOVERY_TIMEOUT_SECONDS,
                )
            )
            discovery = await discover_once(self._client.session)
            self._client.session.adopt(discovery)
            info = self._client.server_info
            if (
                "2026-07-28" not in discovery.supported_versions
                or info is None
                or (info.name, info.version) != ("datapilot-database", "0.1.0")
            ):
                raise ContractFailure("unapproved MCP endpoint")
            tools = await self._client.list_tools()
            self.registry.verify_discovery(tools.tools)
            self.state = "ready"
            # Check bound business identity over the real wire, with a normal journaled call.
            identity = await self.call("get_catalog", {"catalog_version": "retail-metrics-1.0.0"})
            if identity.category != "success":
                self.state, self.failure_code = "failed", identity.code
        except ContractFailure:
            self.bootstrap_failure_kind = "ContractFailure"
            self.state, self.failure_code = "failed", "registry_mismatch"
        except Exception as error:
            self.bootstrap_failure_kind = type(error).__name__
            self.state, self.failure_code = "failed", "connection_failed"
        except BaseException as error:
            # __aexit__ is not called by Python when __aenter__ is cancelled.
            # Unwind the partially opened SDK stack in the same owner task.
            try:
                await self.__aexit__(type(error), error, error.__traceback__)
            finally:
                raise error
        finally:
            self.bootstrap_elapsed_ms = round((monotonic() - opening_started) * 1000, 3)
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        if anyio.get_current_task().id != self._owner:
            raise RuntimeError("MCP context must close in its opening task")
        try:
            await self._stack.__aexit__(exc_type, exc, traceback)
        except Exception:
            self.cleanup_ok = False
        finally:
            self.state = "closed"
            if self._stderr is not None:
                self._stderr.close()
        return False

    async def _append(self, event):
        await anyio.to_thread.run_sync(self.journal.append, event, abandon_on_cancel=False)

    async def call(self, name, arguments):
        client_id = str(uuid4())
        # Keep this context synchronous: introducing an await before the original
        # shielded started journal would change pre-dispatch cancellation behavior.
        # Duration includes client validation and both journal writes, not just SQL.
        with current_recorder().span(
            "tool",
            "mcp_call",
            client_call_id=client_id,
        ) as span:
            result = await self._call(name, arguments, client_id)
            if result.server_call_id is not None:
                span.link(server_call_id=result.server_call_id)
            status = (
                "cancelled"
                if result.category == "cancelled"
                else "unknown"
                if result.uncertain
                else "success"
                if result.category == "success"
                else "failed"
            )
            span.outcome(status)
            return result

    async def _call(self, name, arguments, client_id):
        started = monotonic()
        known = isinstance(name, str) and name in self.registry.tools
        tool = name if known else "<unregistered>"
        result = CallResult(
            client_call_id=client_id,
            connection_id=self.connection_id,
            tool=tool,
            category="state",
            code="connection_not_ready",
        )
        # Never persist input values. Invalid/unserializable input receives a fixed digest.
        try:
            input_hash = digest(arguments)
        except Exception:
            input_hash = digest("invalid_input")
        base = {
            "client_call_id": UUID(client_id),
            "connection_id": UUID(self.connection_id),
            "principal_id": self.scope.principal_id,
            "org_id": self.scope.org_id,
            "scope_sha256": digest(self.scope),
            "tool": tool,
            "input_sha256": input_hash,
        }
        owns_slot = not self._busy
        if owns_slot:
            self._busy = True
        dispatched, cancellation = False, None
        try:
            with anyio.CancelScope(shield=True):
                await self._append(
                    base | {"phase": "started", "category": "state", "code": "started"}
                )
        except Exception:
            if owns_slot:
                self._busy = False
            self.state, self.failure_code = "failed", "journal_unavailable"
            return result.model_copy(update={"category": "journal", "code": "journal_unavailable"})
        try:
            if self.state != "ready":
                code = "connection_closed" if self.state == "closed" else self.failure_code
                result = result.model_copy(update={"code": code})
            elif not owns_slot:
                result = result.model_copy(update={"code": "client_busy", "retryable": True})
            elif self._calls >= self.max_calls:
                result = result.model_copy(update={"code": "client_call_budget_exceeded"})
            elif not known:
                result = result.model_copy(
                    update={"category": "registry", "code": "tool_not_registered"}
                )
            else:
                self._calls += 1
                try:
                    valid = self.registry.validate_arguments(name, arguments)
                except Exception:
                    valid = False
                if not valid:
                    result = result.model_copy(
                        update={"category": "validation", "code": "invalid_tool_arguments"}
                    )
                else:
                    dispatched = True
                    # Session-level call sends exactly once: no Client.call_tool header
                    # mismatch retry, input-required loop, or extension resolver.
                    reply = await self._client.session.call_tool(
                        name,
                        arguments,
                        read_timeout_seconds=self.call_timeout,
                        meta={
                            "datapilot/client_call_id": client_id,
                            "datapilot/connection_id": self.connection_id,
                        },
                        allow_input_required=True,
                        allow_claimed=True,
                    )
                    if not isinstance(reply, CallToolResult):
                        raise ContractFailure("unsupported multi-round or extension result")
                    payload = self.registry.validate_reply(name, arguments, reply, self.scope)
                    if payload["call_id"] in self._received_ids:
                        raise ContractFailure("replayed tool reply")
                    self._received_ids.add(payload["call_id"])
                    if payload["ok"]:
                        result = result.model_copy(
                            update={
                                "category": "success",
                                "code": "ok",
                                "server_call_id": payload["call_id"],
                                "data": payload["data"],
                            }
                        )
                    else:
                        error = payload["error"]
                        code = error["code"]
                        if not re.fullmatch(r"[a-z_]{1,64}", code):
                            raise ContractFailure("invalid tool error code")
                        details = None
                        if code == "ambiguous_metric":
                            # Recompute authorized candidates; do not forward error data.
                            from datapilot.semantic.catalog import load_catalog, resolve_metric
                            from datapilot.semantic.errors import SemanticError

                            try:
                                resolve_metric(arguments["term"], self.scope, load_catalog())
                            except SemanticError as error_definition:
                                details = error_definition.details
                        result = result.model_copy(
                            update={
                                "category": "tool",
                                "code": code,
                                "server_call_id": payload["call_id"],
                                "retryable": bool(error.get("retryable", False)),
                                "details": details,
                            }
                        )
        except MCPError as error:
            category, code = {
                REQUEST_TIMEOUT: ("timeout", "mcp_call_timeout"),
                CONNECTION_CLOSED: ("transport", "mcp_disconnected"),
                -32602: ("protocol", "remote_tool_unavailable"),
            }.get(error.code, ("protocol", "mcp_protocol_error"))
            result = result.model_copy(
                update={"category": category, "code": code, "uncertain": dispatched}
            )
            self.state, self.failure_code = "failed", "connection_not_usable"
        except IdentityFailure:
            result = result.model_copy(
                update={
                    "category": "identity",
                    "code": "identity_mismatch",
                    "uncertain": dispatched,
                }
            )
            self.state, self.failure_code = "failed", "connection_not_usable"
        except (ContractFailure, RuntimeError, ValidationError):
            result = result.model_copy(
                update={
                    "category": "contract",
                    "code": "invalid_tool_reply",
                    "uncertain": dispatched,
                }
            )
            self.state, self.failure_code = "failed", "connection_not_usable"
        except BaseException as error:
            if isinstance(error, anyio.get_cancelled_exc_class()):
                cancellation = error
                result = result.model_copy(
                    update={
                        "category": "cancelled",
                        "code": "call_cancelled",
                        "uncertain": dispatched,
                    }
                )
            elif not isinstance(error, Exception):
                raise
            else:
                result = result.model_copy(
                    update={
                        "category": "transport",
                        "code": "mcp_transport_failure",
                        "uncertain": dispatched,
                    }
                )
            self.state, self.failure_code = "failed", "connection_not_usable"
        finally:
            result = result.model_copy(update={"dispatched": dispatched})
            terminal = base | {
                "phase": "finished",
                "category": result.category,
                "code": result.code,
                "server_call_id": UUID(result.server_call_id) if result.server_call_id else None,
                "dispatched": dispatched,
                "uncertain": result.uncertain,
                "elapsed_ms": round((monotonic() - started) * 1000, 3),
                "result_id": (result.data or {}).get(
                    "fingerprint", (result.data or {}).get("plan_id")
                ),
            }
            # Shield only the finite journal write, never a live transport context exit.
            with anyio.CancelScope(shield=True):
                try:
                    await self._append(terminal)
                except Exception:
                    self.state, self.failure_code = "failed", "journal_unavailable"
                    result = result.model_copy(
                        update={
                            "category": "journal",
                            "code": "journal_unavailable",
                            "data": None,
                            "uncertain": dispatched,
                        }
                    )
            if owns_slot:
                self._busy = False
        if cancellation is not None:
            raise cancellation
        return result
