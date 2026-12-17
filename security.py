"""认证与权限：密码哈希、JWT 签发/校验、家庭角色校验。"""
import datetime
import os

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

import database

SECRET_KEY = os.environ.get("SAGE_SECRET_KEY", "sage-shield-dev-secret-change-me")
ALGORITHM = "HS256"
ACCESS_TOKEN_MINUTES = int(os.environ.get("SAGE_ACCESS_TOKEN_MINUTES", "720"))
REFRESH_TOKEN_DAYS = int(os.environ.get("SAGE_REFRESH_TOKEN_DAYS", "30"))

_bearer = HTTPBearer(auto_error=False)


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8")[:72], bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8")[:72], password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def _create_token(user_id: int, token_type: str, expires_delta: datetime.timedelta) -> str:
    now = _utcnow()
    payload = {
        "sub": str(user_id),
        "type": token_type,
        "iat": now,
        "exp": now + expires_delta,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def create_access_token(user_id: int) -> str:
    return _create_token(user_id, "access", datetime.timedelta(minutes=ACCESS_TOKEN_MINUTES))


def create_refresh_token(user_id: int) -> str:
    return _create_token(user_id, "refresh", datetime.timedelta(days=REFRESH_TOKEN_DAYS))


def decode_token(token: str, expected_type: str = "access") -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    if payload.get("type") != expected_type:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    return payload


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer),
    db: Session = Depends(database.get_db),
) -> database.User:
    if credentials is None or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    payload = decode_token(credentials.credentials, "access")
    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token subject")
    user = db.query(database.User).filter(database.User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user


def get_membership(db: Session, user_id: int, home_id: int):
    return db.query(database.Membership).filter(
        database.Membership.user_id == user_id,
        database.Membership.home_id == home_id,
    ).first()


def is_home_admin(user: database.User, membership) -> bool:
    if user.role == "platform_admin":
        return True
    return bool(membership and membership.role in (database.HOME_ROLE_OWNER, database.HOME_ROLE_ADMIN))


def require_home_access(db: Session, user: database.User, home_id: int):
    """要求用户是家庭成员或平台管理员，返回 membership（平台管理员可能为 None）。"""
    membership = get_membership(db, user.id, home_id)
    if membership is None and user.role != "platform_admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this home")
    return membership


def require_home_admin(db: Session, user: database.User, home_id: int):
    membership = require_home_access(db, user, home_id)
    if not is_home_admin(user, membership):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Home admin permission required")
    return membership
