from datetime import datetime
from typing import Optional
from pydantic import BaseModel


class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int


class RefreshToken(BaseModel):
    refresh_token: str


class LoginRequest(BaseModel):
    email: str
    password: str


class LoginResponse(BaseModel):
    success: bool = True
    user: dict
    tokens: Token


class RegisterResponse(BaseModel):
    success: bool = True
    user: dict
    message: str


class LogoutRequest(BaseModel):
    refresh_token: str


class LogoutResponse(BaseModel):
    success: bool = True
    message: str = "Logged out successfully"


class RefreshTokenDB(BaseModel):
    token: str
    user_id: str
    created_at: datetime
    expires_at: datetime
    revoked: bool = False
