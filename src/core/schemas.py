from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from ..core.models import ScamType


class ScamNumberBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    phone_number: str = Field(..., min_length=5, max_length=30)
    scam_type: ScamType = ScamType.GENERAL
    caller_name: Optional[str] = None
    notes: Optional[str] = None
    confidence: float = 1.0
    is_blocked: bool = True
    metadata_json: Optional[dict] = None

class ScamNumberCreate(ScamNumberBase):
    pass

class ScamNumberResponse(ScamNumberBase):
    id: int
    first_seen: datetime
    last_seen: datetime
    report_count: int


class ScamReportBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    phone_number: str = Field(..., min_length=5, max_length=30)
    reported_by: Optional[str] = None
    scam_type: ScamType = ScamType.GENERAL
    notes: Optional[str] = None

class ScamReportCreate(ScamReportBase):
    pass

class ScamReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    phone_number: str
    scam_type: ScamType
    reported_by: Optional[str]
    notes: Optional[str]
    is_verified: bool
    created_at: datetime


class UserBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    phone_number: str = Field(..., min_length=5, max_length=30)
    email: Optional[str] = None
    name: Optional[str] = None
    notification_enabled: bool = True

class UserCreate(UserBase):
    pass

class UserResponse(UserBase):
    id: int
    created_at: datetime


class CallRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    call_sid: str
    from_number: str
    to_number: Optional[str]
    status: str
    started_at: datetime
    ended_at: Optional[datetime]
    recording_url: Optional[str]
    transcript: Optional[str]
    scam_detected: bool
    scam_confidence: float


class PersonaBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    key: str = Field(..., min_length=2, max_length=100, pattern=r"^[a-z0-9_\-]+$")
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = None
    system_prompt: str = Field(..., min_length=10)
    greeting: Optional[str] = None
    voice_id: Optional[str] = ""
    is_active: bool = True
    is_default: bool = False


class PersonaCreate(PersonaBase):
    pass


class PersonaUpdate(BaseModel):
    key: Optional[str] = Field(None, min_length=2, max_length=100, pattern=r"^[a-z0-9_\-]+$")
    name: Optional[str] = None
    description: Optional[str] = None
    system_prompt: Optional[str] = None
    greeting: Optional[str] = None
    voice_id: Optional[str] = None
    is_active: Optional[bool] = None
    is_default: Optional[bool] = None


class PersonaResponse(PersonaBase):
    id: int
    created_at: datetime
    updated_at: datetime


class UserUpdate(BaseModel):
    email: Optional[str] = None
    name: Optional[str] = None
    notification_enabled: Optional[bool] = None
