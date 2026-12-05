from datetime import datetime, timezone
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session
from .config import get_settings
from .database import get_db
from .models import User, UserSession
from .security import token_digest

def current_session(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    raw = request.cookies.get(settings.session_cookie_name)
    if not raw:
        raise HTTPException(status_code=401, detail="Authentication required.")
    session = db.query(UserSession).filter(UserSession.token_hash == token_digest(raw), UserSession.revoked_at.is_(None)).first()
    now = datetime.now(timezone.utc)
    if not session or session.expires_at.replace(tzinfo=timezone.utc) <= now:
        raise HTTPException(status_code=401, detail="Session expired.")
    user = db.query(User).filter(User.id == session.user_id, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=401, detail="Account unavailable.")
    return user, session

def require_csrf(request: Request, session_data=Depends(current_session)):
    user, session = session_data
    settings = get_settings()
    cookie_token = request.cookies.get(settings.csrf_cookie_name, "")
    header_token = request.headers.get("x-csrf-token", "")
    if not cookie_token or not header_token or cookie_token != header_token or token_digest(header_token) != session.csrf_hash:
        raise HTTPException(status_code=403, detail="CSRF validation failed.")
    return user, session
