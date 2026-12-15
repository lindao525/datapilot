"""Join global financial facts to a fenced task without reissuing ambiguous requests."""

import re

import sqlalchemy as sa

from datapilot.model.errors import ModelError
from datapilot.persistence.schema_recovery import analysis_model_receipts, analysis_operations


class RecoveryModelReceipt:
    """Internal model adapter. Financial writes use the budget transaction's connection.

    A receipt records a fact, even when the sender lost its lease. Only the current
    worker may read/adopt it via ``cached`` and then finish the business operation.
    Neither reading nor receipt insertion invokes the provider.
    """

    def __init__(self, store, token, vault, op_key, input_sha):
        if (
            not isinstance(op_key, str)
            or not 1 <= len(op_key) <= 128
            or not isinstance(input_sha, str)
            or re.fullmatch(r"[0-9a-f]{64}", input_sha) is None
        ):
            raise ModelError("recovery_invalid_input", "模型恢复绑定参数无效")
        self.store, self.token, self.vault = store, token, vault
        self.op_key, self.input_sha = op_key, input_sha

    def binding(self):
        """Stable across attempts, bound to ownership, input, runtime and data epoch."""
        token = self.token
        return {
            "purpose": "model_financial_receipt_v1",
            "query_id": str(token.query_id),
            "principal_id": token.principal_id,
            "org_id": token.org_id,
            "scope_sha256": token.scope_sha256,
            "binding_sha256": token.binding_sha256,
            "data_version": token.data_version,
            "op_key": self.op_key,
            "input_sha256": self.input_sha,
            "key_id": self.vault.key_id,
        }

    def cached(self):
        """Return an authenticated result/error; bound calls without receipts never retry."""
        callid, receipt = self._read_receipt()
        if callid is None:
            return None
        if receipt is None:
            raise ModelError(
                "model_execution_uncertain",
                "已绑定模型调用尚无持久回执，禁止再次发送请求",
                status=409,
                details={"model_call_id": str(callid), "execution_uncertain": True},
            )
        return self._restore(receipt["payload"], callid, receipt)

    def read_receipt(self):
        """Read a fenced, authenticated financial fact, including its original ciphertext.

        Return None when no receipt exists. A caller adopting this fact must still
        use the current token in ``finish_operation``. This method never dispatches
        HTTP and does not reinterpret a recorded model failure as an exception.
        """
        return self._read_receipt()[1]

    def read_payload(self):
        """Return the authenticated result/error envelope without issuing HTTP."""
        receipt = self.read_receipt()
        return receipt["payload"] if receipt is not None else None

    def _read_receipt(self):
        with self.store.tx(self.token) as connection:
            operation = (
                connection.execute(
                    sa.select(analysis_operations).where(
                        analysis_operations.c.query_id == self.token.query_id,
                        analysis_operations.c.op_key == self.op_key,
                    )
                )
                .mappings()
                .one_or_none()
            )
            if (
                operation is None
                or operation["kind"] != "model"
                or operation["input_sha256"] != self.input_sha
            ):
                raise ModelError("recovery_operation_conflict", "模型操作与恢复输入不一致")
            callid = operation["model_call_id"]
            if callid is None:
                return None, None
            receipt = (
                connection.execute(
                    sa.select(analysis_model_receipts).where(
                        analysis_model_receipts.c.model_call_id == callid,
                        analysis_model_receipts.c.query_id == self.token.query_id,
                        analysis_model_receipts.c.op_key == self.op_key,
                    )
                )
                .mappings()
                .one_or_none()
            )
            if receipt is None:
                return callid, None
            payload = self.vault.open(receipt["encrypted_result"], binding=self.binding())
            return callid, {**dict(receipt), "model_call_id": callid, "payload": payload}

    @staticmethod
    def _restore(payload, callid, row):
        invalid = ModelError("recovery_invalid_receipt", "模型恢复回执结构或绑定无效", status=503)
        if type(payload) is not dict:
            raise invalid
        if set(payload) == {"result"} and row["status"] == "succeeded":
            result = payload["result"]
            if (
                type(result) is not dict
                or set(result) != {"proposal", "validation", "execution_status", "receipt"}
                or type(result["proposal"]) is not dict
                or result["execution_status"] != "proposed_not_executed"
            ):
                raise invalid
            receipt = result["receipt"]
        elif set(payload) == {"error", "receipt"} and row["status"] in {"failed", "uncertain"}:
            error = payload["error"]
            if (
                type(error) is not dict
                or set(error) != {"code", "message", "status", "details"}
                or type(error["code"]) is not str
                or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", error["code"]) is None
                or type(error["status"]) is not int
                or not 400 <= error["status"] <= 599
                or type(error["details"]) is not dict
                or error["details"]
                != {
                    "model_call_id": str(callid),
                    "execution_uncertain": row["actual_micro"] is None,
                }
            ):
                raise invalid
            receipt = payload["receipt"]
        else:
            raise invalid
        if (
            type(receipt) is not dict
            or receipt.get("model_call_id") != str(callid)
            or receipt.get("cost_micro_cny") != row["actual_micro"]
        ):
            raise invalid
        if "error" in payload:
            # Never reconstruct an exception from repr, arbitrary messages or raw responses.
            raise ModelError(
                error["code"],
                "模型请求未交付有效结果，请根据错误代码核对",
                status=error["status"],
                details=error["details"],
            )
        return result

    def on_reserved(self, connection, identifier):
        self.store.bind_model_call_tx(connection, self.token, self.op_key, identifier)

    def on_settled(self, connection, settlement, payload):
        """Do not check the lease here: genuine global charges outlive business ownership."""
        actual = settlement["actual_micro"]
        status = (
            "succeeded" if "result" in payload else "failed" if actual is not None else "uncertain"
        )
        encrypted = self.vault.seal(payload, binding=self.binding())
        return self.store.append_model_receipt_tx(
            connection,
            settlement["call_id"],
            self.token.query_id,
            self.op_key,
            encrypted,
            status,
            actual,
        )
