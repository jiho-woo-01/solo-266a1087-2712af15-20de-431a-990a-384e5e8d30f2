"""Pydantic request models for the print proxy API."""

from __future__ import annotations

from pydantic import BaseModel, Field


class QueryRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253, description="要查询 A 记录的域名")
    timeout: float = Field(
        default=2.0,
        ge=0.05,
        le=30.0,
        description="本次调用的最长等候时间（秒）；并发调用各自计时",
    )
    refresh: bool = Field(
        default=False,
        description="为 true 时跳过新鲜缓存直接向权威端查询（仍受 timeout 约束）",
    )


class DomainUpsertRequest(BaseModel):
    addresses: list[str] = Field(..., min_length=1, description="A 记录地址列表")
    ttl: int = Field(default=60, ge=0, le=86400)
    delay: float | None = Field(
        default=None, ge=0.0, le=300.0, description="权威端对该域名的应答延迟（秒）"
    )


class DelayRequest(BaseModel):
    domain: str | None = Field(default=None, description="留空则设置全局默认延迟")
    seconds: float = Field(..., ge=0.0, le=300.0)
