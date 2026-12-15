"""Read only this project's private model credential, never a foreign full settings file."""

import re

from pydantic import BaseModel, ConfigDict, SecretStr, model_validator

from datapilot.model.errors import ModelError


class ModelCredential(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    host: str
    api_key: SecretStr

    @model_validator(mode="after")
    def approved(self):
        if (
            not re.fullmatch(
                r"https://(?:dashscope\.aliyuncs\.com|[A-Za-z0-9-]+\.cn-beijing\.maas\.aliyuncs\.com)",
                self.host,
            )
            or not self.api_key.get_secret_value().strip()
        ):
            raise ValueError("approved Beijing HTTPS host and credential required")
        return self


def load_credential(data_dir):
    path = data_dir / "secrets/model-local.json"
    try:
        if path.resolve().parent != (data_dir / "secrets").resolve():
            raise ValueError("private model path escaped")
        return ModelCredential.model_validate_json(path.read_bytes())
    except Exception:
        raise ModelError(
            "model_not_configured", "本项目模型私有配置缺失或无效", status=503
        ) from None
