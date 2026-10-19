"""Pydantic models and schemas for SENTINEL control channel."""
from __future__ import annotations

import json
import secrets
import time
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Union
from pydantic import BaseModel, Field, field_validator


class MessageType(str, Enum):
    VERDICT = "VERDICT"
    ACTION = "ACTION"
    MUTATE_CMD = "MUTATE_CMD"
    ACK = "ACK"


class AttackStage(str, Enum):
    RECONNAISSANCE = "RECONNAISSANCE"
    PROBING = "PROBING"
    EXPLOITATION = "EXPLOITATION"
    EXFILTRATION = "EXFILTRATION"


class ActionType(str, Enum):
    BLOCK = "BLOCK"
    THROTTLE = "THROTTLE"
    ISOLATE = "ISOLATE"
    REDIRECT = "REDIRECT"


class SurfaceType(str, Enum):
    ROUTES = "ROUTES"
    PARAM_NAMES = "PARAM_NAMES"
    FAKE_CREDS = "FAKE_CREDS"
    FILE_PATHS = "FILE_PATHS"
    BANNERS = "BANNERS"


class AckStatus(str, Enum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    REJECTED = "REJECTED"


def generate_nonce() -> str:
    """Generate a high-entropy 128-bit hex nonce."""
    return secrets.token_hex(16)


class EncryptedEnvelope(BaseModel):
    """Cryptographic wire envelope for all SENTINEL control communications."""
    version: Literal["1.0"] = "1.0"
    sender_id: str = Field(..., min_length=1)
    recipient_id: str = Field(..., min_length=1)
    key_id: str = Field(..., min_length=1)
    nonce: str = Field(default_factory=generate_nonce, min_length=16)
    timestamp: float = Field(default_factory=time.time)
    ciphertext: str = Field(..., description="Base64-encoded ciphertext")
    tag: str = Field(..., description="Base64-encoded 16-byte authentication tag")
    signature: str = Field(..., description="Base64-encoded ECDSA signature over envelope headers + ciphertext")

    def to_wire_bytes(self) -> bytes:
        return self.model_dump_json().encode("utf-8")

    @classmethod
    def from_wire_bytes(cls, data: bytes) -> "EncryptedEnvelope":
        return cls.model_validate_json(data.decode("utf-8"))


class Verdict(BaseModel):
    """Detection verdict produced by ML + Snort IDS."""
    version: Literal["1.0"] = "1.0"
    message_type: Literal["VERDICT"] = "VERDICT"
    session_id: str = Field(..., min_length=1)
    src_ip: str = Field(..., min_length=7)
    stage: AttackStage
    sophistication: int = Field(..., ge=1, le=5)
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence: List[str] = Field(default_factory=list)
    timestamp: float = Field(default_factory=time.time)
    nonce: str = Field(default_factory=generate_nonce, min_length=16)

    @field_validator("src_ip")
    @classmethod
    def validate_ipv4(cls, v: str) -> str:
        parts = v.split(".")
        if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            raise ValueError(f"Invalid IPv4 address: {v}")
        return v


class Action(BaseModel):
    """Autonomous response action produced by Response Engine."""
    version: Literal["1.0"] = "1.0"
    message_type: Literal["ACTION"] = "ACTION"
    action_type: ActionType
    target: str = Field(..., min_length=1)
    ttl: int = Field(default=3600, ge=0)
    reason: str = Field(..., min_length=1)
    timestamp: float = Field(default_factory=time.time)
    nonce: str = Field(default_factory=generate_nonce, min_length=16)


class MutateCmd(BaseModel):
    """Honeynet mutation instruction."""
    version: Literal["1.0"] = "1.0"
    message_type: Literal["MUTATE_CMD"] = "MUTATE_CMD"
    seed: int
    surfaces: List[SurfaceType] = Field(default_factory=lambda: list(SurfaceType))
    timestamp: float = Field(default_factory=time.time)
    nonce: str = Field(default_factory=generate_nonce, min_length=16)


class Ack(BaseModel):
    """Response receipt acknowledgment."""
    version: Literal["1.0"] = "1.0"
    message_type: Literal["ACK"] = "ACK"
    ref_nonce: str = Field(..., min_length=16)
    status: AckStatus
    details: str = Field(default="")
    timestamp: float = Field(default_factory=time.time)
    nonce: str = Field(default_factory=generate_nonce, min_length=16)


PayloadMessage = Union[Verdict, Action, MutateCmd, Ack]


def parse_payload(raw_json: Union[str, bytes, dict]) -> PayloadMessage:
    """Parse raw JSON data into the corresponding strongly typed model."""
    if isinstance(raw_json, (str, bytes)):
        data = json.loads(raw_json)
    else:
        data = raw_json

    mtype = data.get("message_type")
    if mtype == "VERDICT":
        return Verdict.model_validate(data)
    elif mtype == "ACTION":
        return Action.model_validate(data)
    elif mtype == "MUTATE_CMD":
        return MutateCmd.model_validate(data)
    elif mtype == "ACK":
        return Ack.model_validate(data)
    else:
        raise ValueError(f"Unknown message_type: {mtype}")
