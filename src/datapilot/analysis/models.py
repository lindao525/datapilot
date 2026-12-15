"""Single-turn analysis input; caller cannot supply identity, SQL, results or tools."""

from datetime import date
from typing import Literal

from pydantic import Field, field_validator

from datapilot.semantic.models import Contract, PeriodSpec


class QueryInput(Contract):
    question: str = Field(min_length=1, max_length=2000)
    reference_date: date
    mode: Literal["intent", "sql"] = "intent"

    @field_validator("reference_date", mode="before")
    @classmethod
    def explicit_date(cls, value):
        return PeriodSpec.calendar_dates_only(value)

    @field_validator("question")
    @classmethod
    def utf8_limit(cls, value):
        try:
            if not value.strip() or len(value.encode("utf-8")) > 2000:
                raise ValueError("question exceeds UTF-8 limit or is blank")
        except UnicodeError:
            raise ValueError("question must be valid UTF-8") from None
        return value
