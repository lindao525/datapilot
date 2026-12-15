"""Public identity DTOs keep credentials and persistence records private."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, SecretStr

from datapilot.semantic.models import TrustedScope

Role = Literal["viewer", "analyst", "org_admin"]


class IdentityError(Exception):
    def __init__(self, code: str, message: str, status: int = 401):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status
        self.details = {}


class IdentityDTO(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class UserDTO(IdentityDTO):
    user_id: str
    username: str


class OrgDTO(IdentityDTO):
    org_id: str
    name: str


class MembershipDTO(OrgDTO):
    role: Role


class AuthContext(IdentityDTO):
    user: UserDTO
    org: OrgDTO
    role: Role
    scope: TrustedScope
    orgs: tuple[MembershipDTO, ...]
    expires_at: datetime | None = None

    @property
    def user_id(self):
        return self.user.user_id

    @property
    def org_id(self):
        return self.org.org_id


class SessionDTO(IdentityDTO):
    token: SecretStr
    context: AuthContext

    @property
    def expires_at(self):
        return self.context.expires_at
