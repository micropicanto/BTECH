from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field


BoundedText = Annotated[str, Field(min_length=1, max_length=500)]


class AIHypothesis(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        strict=True,
        allow_inf_nan=False,
    )

    hypothesis: str = Field(min_length=5, max_length=500)
    confidence: float = Field(ge=0, le=1)
    supporting_evidence: list[BoundedText] = Field(default_factory=list, max_length=6)
    contradicting_evidence: list[BoundedText] = Field(default_factory=list, max_length=6)


class AIAnalysis(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        strict=True,
        allow_inf_nan=False,
    )

    summary: str = Field(min_length=5, max_length=1000)
    evidence: list[BoundedText] = Field(default_factory=list, max_length=10)
    hypotheses: list[AIHypothesis] = Field(default_factory=list, max_length=5)
    missing_information: list[BoundedText] = Field(default_factory=list, max_length=10)
    uncertainty: str = Field(min_length=1, max_length=1000)
    recommendations: list[BoundedText] = Field(default_factory=list, max_length=10)
