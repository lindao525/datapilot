"""Fixed-slot Redis storage: bounded bytes, authenticated binding and absolute TTL."""

import hashlib
from time import time

from cryptography.fernet import Fernet

from datapilot.query_cache.models import MAX_CACHE_ENTRIES, MAX_RESULT_BYTES
from datapilot.recovery.crypto import _decode, _encode

MAX_CIPHERTEXT_BYTES = 4 * ((MAX_RESULT_BYTES + 32768 + 75) // 3 + 1)


class EncryptedQueryStore:
    def __init__(self, client, key, *, ttl_seconds=60, clock=time):
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 60:
            raise ValueError("invalid query cache TTL")
        self.client, self.cipher = client, Fernet(key)
        self.ttl_seconds, self.clock = ttl_seconds, clock

    @staticmethod
    def key(binding):
        # Fixed slots cap key count without SCAN, transactions, scripts or queue eviction.
        fingerprint = hashlib.sha256(_encode(binding)).hexdigest()
        slot = int(fingerprint, 16) % MAX_CACHE_ENTRIES
        return f"datapilot:query-cache:v1:{binding['source']['database_name']}:{slot}"

    def get(self, binding):
        try:
            raw = self.client.get(self.key(binding))
        except Exception:
            return None, "miss_unavailable", None
        if raw is None:
            return None, "miss_absent", None
        try:
            if type(raw) is not bytes or len(raw) > MAX_CIPHERTEXT_BYTES:
                raise ValueError
            value = _decode(self.cipher.decrypt(raw, ttl=self.ttl_seconds))
            if type(value) is not dict or set(value) != {
                "binding",
                "created_at",
                "expires_at",
                "result",
            }:
                raise ValueError
            now = self.clock()
            created, expires = value["created_at"], value["expires_at"]
            if (
                _encode(value["binding"]) != _encode(binding)
                or type(created) not in (int, float)
                or type(expires) not in (int, float)
                or not created <= now < expires <= created + self.ttl_seconds
                or len(_encode(value["result"])) > MAX_RESULT_BYTES
                or type(value["result"]) is not dict
            ):
                raise ValueError
            return value["result"], "hit", round((now - created) * 1000, 3)
        except Exception:
            return None, "miss_invalid", None

    def put(self, binding, result):
        try:
            if len(_encode(result)) > MAX_RESULT_BYTES:
                return "fill_too_large"
            created = self.clock()
            token = self.cipher.encrypt(
                _encode(
                    {
                        "binding": binding,
                        "created_at": created,
                        "expires_at": created + self.ttl_seconds,
                        "result": result,
                    }
                )
            )
            if len(token) > MAX_CIPHERTEXT_BYTES:
                return "fill_too_large"
            self.client.set(self.key(binding), token, ex=self.ttl_seconds)
            return "filled"
        except Exception:
            return "fill_unavailable"

    def close(self):
        try:
            self.client.close()
        except Exception:
            pass
