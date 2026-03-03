from datetime import datetime
from typing import Optional
from pydantic import BaseModel


class SessionBase(BaseModel):
    device_name: Optional[str] = None
    device_fingerprint: Optional[str] = None


class LoginRequestWithDevice(BaseModel):
    email: str
    password: str
    device_name: Optional[str] = None
    device_fingerprint: Optional[str] = None


class SessionResponse(BaseModel):
    session_id: str
    device_name: Optional[str] = None
    ip_address: Optional[str] = None
    location: Optional[str] = None
    created_at: datetime
    last_used_at: datetime
    is_current: bool = False
    is_active: bool = True
    
    class Config:
        from_attributes = True


class SessionListResponse(BaseModel):
    success: bool = True
    sessions: list[SessionResponse]
    total_count: int


class SessionRevokeResponse(BaseModel):
    success: bool = True
    message: str
    session_id: Optional[str] = None
    revoked_count: Optional[int] = None
