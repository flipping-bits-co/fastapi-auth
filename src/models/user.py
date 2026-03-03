from datetime import datetime
from typing import Optional
from pydantic import BaseModel, EmailStr, Field


class UserBase(BaseModel):
    email: EmailStr
    username: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None


class UserCreate(UserBase):
    password: str = Field(..., min_length=12)


class UserResponse(UserBase):
    user_id: str
    created_at: datetime
    email_verified: bool = False
    
    class Config:
        from_attributes = True


class UserInDB(UserBase):
    user_id: str
    hashed_password: str
    created_at: datetime
    last_login: Optional[datetime] = None
    email_verified: bool = False
    is_active: bool = True
