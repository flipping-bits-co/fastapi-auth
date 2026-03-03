from datetime import datetime
from fastapi import APIRouter, HTTPException, status, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_
from src.models.user import UserCreate
from src.models.auth import (
    LoginResponse, Token, 
    RegisterResponse, RefreshToken, LogoutRequest, LogoutResponse
)
from src.models.session import (
    LoginRequestWithDevice, SessionResponse, SessionListResponse, SessionRevokeResponse
)
from src.models.tables import User, Session
from src.utils.security import (
    get_password_hash, verify_password, 
    create_access_token, create_refresh_token, decode_token
)
from src.database.db import get_async_session
from src.config import settings

router = APIRouter(prefix="/auth", tags=["authentication"])
security = HTTPBearer()


async def get_current_user_and_session(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    session: AsyncSession = Depends(get_async_session)
) -> tuple[User, Session]:
    token = credentials.credentials
    payload = decode_token(token)
    
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials"
        )
    
    user_id = payload.get("user_id")
    session_id = payload.get("session_id")
    
    if not user_id or not session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload"
        )
    
    result = await session.execute(
        select(Session).where(
            and_(
                Session.session_id == session_id,
                Session.user_id == user_id,
                Session.is_active == True
            )
        )
    )
    user_session = result.scalar_one_or_none()
    
    if not user_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked or expired"
        )
    
    if datetime.utcnow() > user_session.expires_at:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired"
        )
    
    result = await session.execute(
        select(User).where(User.id == user_id)
    )
    user = result.scalar_one_or_none()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    return user, user_session


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    session: AsyncSession = Depends(get_async_session)
) -> User:
    user, _ = await get_current_user_and_session(credentials, session)
    return user


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register(
    user_data: UserCreate,
    session: AsyncSession = Depends(get_async_session)
):
    email_lower = user_data.email.lower()
    username_lower = user_data.username.lower()
    
    result = await session.execute(
        select(User).where(User.email == email_lower)
    )
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already exists"
        )
    
    result = await session.execute(
        select(User).where(User.username == username_lower)
    )
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already taken"
        )
    
    new_user = User(
        email=email_lower,
        username=username_lower,
        first_name=user_data.first_name,
        last_name=user_data.last_name,
        hashed_password=get_password_hash(user_data.password),
        created_at=datetime.utcnow(),
        email_verified=True
    )
    
    session.add(new_user)
    await session.commit()
    await session.refresh(new_user)
    
    return RegisterResponse(
        success=True,
        user={
            "user_id": new_user.id,
            "email": new_user.email,
            "username": new_user.username,
            "created_at": new_user.created_at.isoformat() + "Z"
        },
        message="User registered successfully"
    )


@router.post("/login", response_model=LoginResponse)
async def login(
    login_data: LoginRequestWithDevice,
    request: Request,
    session: AsyncSession = Depends(get_async_session)
):
    result = await session.execute(
        select(User).where(User.email == login_data.email.lower())
    )
    user = result.scalar_one_or_none()
    
    if not user or not verify_password(login_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive"
        )
    
    refresh_token_str, refresh_expires_at = create_refresh_token(user.id)
    
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    new_session = Session(
        user_id=user.id,
        refresh_token=refresh_token_str,
        device_name=login_data.device_name,
        device_fingerprint=login_data.device_fingerprint,
        user_agent=user_agent,
        ip_address=client_ip,
        created_at=datetime.utcnow(),
        last_used_at=datetime.utcnow(),
        expires_at=refresh_expires_at,
        is_active=True
    )
    session.add(new_session)
    await session.flush()
    
    access_token = create_access_token(
        data={
            "user_id": user.id, 
            "email": user.email,
            "session_id": new_session.session_id
        }
    )
    
    user.last_login = datetime.utcnow()
    await session.commit()
    
    return LoginResponse(
        success=True,
        user={
            "user_id": user.id,
            "email": user.email,
            "username": user.username,
            "email_verified": user.email_verified
        },
        tokens=Token(
            access_token=access_token,
            refresh_token=refresh_token_str,
            token_type="Bearer",
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
        )
    )


@router.post("/refresh", response_model=dict)
async def refresh_access_token(
    refresh_data: RefreshToken,
    request: Request,
    session: AsyncSession = Depends(get_async_session)
):
    result = await session.execute(
        select(Session).where(Session.refresh_token == refresh_data.refresh_token)
    )
    user_session = result.scalar_one_or_none()
    
    if not user_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    if not user_session.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked"
        )
    
    if datetime.utcnow() > user_session.expires_at:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired"
        )
    
    result = await session.execute(
        select(User).where(User.id == user_session.user_id)
    )
    user = result.scalar_one_or_none()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    user_session.last_used_at = datetime.utcnow()
    user_session.ip_address = request.client.host if request.client else user_session.ip_address
    
    access_token = create_access_token(
        data={
            "user_id": user.id, 
            "email": user.email,
            "session_id": user_session.session_id
        }
    )
    
    await session.commit()
    
    return {
        "success": True,
        "tokens": {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
        },
        "session": {
            "session_id": user_session.session_id,
            "last_used_at": user_session.last_used_at.isoformat() + "Z"
        }
    }


@router.post("/logout", response_model=LogoutResponse)
async def logout(
    logout_data: LogoutRequest,
    session: AsyncSession = Depends(get_async_session)
):
    result = await session.execute(
        select(Session).where(Session.refresh_token == logout_data.refresh_token)
    )
    user_session = result.scalar_one_or_none()
    
    if not user_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    user_session.is_active = False
    await session.commit()
    
    return LogoutResponse(
        success=True,
        message="Logged out successfully"
    )


@router.get("/me", response_model=dict)
async def get_current_user_profile(
    current_user: User = Depends(get_current_user)
):
    return {
        "success": True,
        "user": {
            "user_id": current_user.id,
            "email": current_user.email,
            "username": current_user.username,
            "first_name": current_user.first_name,
            "last_name": current_user.last_name,
            "email_verified": current_user.email_verified,
            "created_at": current_user.created_at.isoformat() + "Z",
            "last_login": current_user.last_login.isoformat() + "Z" if current_user.last_login else None
        }
    }


@router.get("/sessions", response_model=SessionListResponse)
async def list_sessions(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    session: AsyncSession = Depends(get_async_session)
):
    user, current_session = await get_current_user_and_session(credentials, session)
    
    result = await session.execute(
        select(Session).where(
            and_(
                Session.user_id == user.id,
                Session.is_active == True
            )
        ).order_by(Session.last_used_at.desc())
    )
    sessions_list = result.scalars().all()
    
    session_responses = [
        SessionResponse(
            session_id=s.session_id,
            device_name=s.device_name,
            ip_address=s.ip_address,
            location=s.location,
            created_at=s.created_at,
            last_used_at=s.last_used_at,
            is_current=(s.session_id == current_session.session_id),
            is_active=s.is_active
        )
        for s in sessions_list
    ]
    
    return SessionListResponse(
        success=True,
        sessions=session_responses,
        total_count=len(session_responses)
    )


@router.delete("/sessions/{session_id}", response_model=SessionRevokeResponse)
async def revoke_session(
    session_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    session: AsyncSession = Depends(get_async_session)
):
    user, current_session = await get_current_user_and_session(credentials, session)
    
    result = await session.execute(
        select(Session).where(
            and_(
                Session.session_id == session_id,
                Session.user_id == user.id
            )
        )
    )
    target_session = result.scalar_one_or_none()
    
    if not target_session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found"
        )
    
    target_session.is_active = False
    await session.commit()
    
    return SessionRevokeResponse(
        success=True,
        message="Session revoked successfully",
        session_id=session_id
    )


@router.post("/sessions/revoke-others", response_model=SessionRevokeResponse)
async def revoke_other_sessions(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    session: AsyncSession = Depends(get_async_session)
):
    user, current_session = await get_current_user_and_session(credentials, session)
    
    result = await session.execute(
        select(Session).where(
            and_(
                Session.user_id == user.id,
                Session.is_active == True,
                Session.session_id != current_session.session_id
            )
        )
    )
    other_sessions = result.scalars().all()
    
    revoked_count = 0
    for s in other_sessions:
        s.is_active = False
        revoked_count += 1
    
    await session.commit()
    
    return SessionRevokeResponse(
        success=True,
        message="All other sessions revoked",
        revoked_count=revoked_count
    )


@router.post("/sessions/revoke-all", response_model=SessionRevokeResponse)
async def revoke_all_sessions(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    session: AsyncSession = Depends(get_async_session)
):
    user, _ = await get_current_user_and_session(credentials, session)
    
    result = await session.execute(
        select(Session).where(
            and_(
                Session.user_id == user.id,
                Session.is_active == True
            )
        )
    )
    all_sessions = result.scalars().all()
    
    revoked_count = 0
    for s in all_sessions:
        s.is_active = False
        revoked_count += 1
    
    await session.commit()
    
    return SessionRevokeResponse(
        success=True,
        message="All sessions revoked",
        revoked_count=revoked_count
    )


