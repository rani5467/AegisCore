import re
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from app.db import models, session
from app.core import security, config
from app.core.rate_limiter import limiter
from pydantic import BaseModel

router = APIRouter(prefix="/auth", tags=["auth"])

class Token(BaseModel):
    access_token: str
    token_type: str
    role: str
    plan: str

@router.post("/login", response_model=Token)
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(session.get_db)):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    if not user or not security.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    token = security.create_access_token({"sub": user.username, "role": user.role})
    return {"access_token": token, "token_type": "bearer", "role": user.role, "plan": user.plan}

async def get_current_user(token: str = Depends(security.oauth2_scheme), db: Session = Depends(session.get_db)):
    from jose import JWTError, jwt
    try:
        payload = jwt.decode(token, config.SECRET_KEY, algorithms=[config.ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Token invalide")
        user = db.query(models.User).filter(models.User.username == username).first()
        if user is None:
            raise HTTPException(status_code=401, detail="Utilisateur non trouvé")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Token expiré ou invalide")

@router.get("/me")
async def me(current_user: models.User = Depends(get_current_user)):
    return {
        "username": current_user.username,
        "role": current_user.role,
        "plan": current_user.plan,
        "email": current_user.email
    }

ALLOWED_REGISTER_ROLES = {"analyst"}

class RegisterRequest(BaseModel):
    username: str
    password: str
    email: str = ""
    role: str = "analyst"

class RefreshResponse(BaseModel):
    access_token: str
    token_type: str

@router.post("/register")
@limiter.limit("5/hour")
async def register(request: Request, req: RegisterRequest, db: Session = Depends(session.get_db)):
    """Register a new user account."""
    existing = db.query(models.User).filter(models.User.username == req.username).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username already exists")
    if req.role not in ALLOWED_REGISTER_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role")
    if len(req.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    if not re.search(r'[A-Za-z]', req.password) or not re.search(r'[0-9]', req.password):
        raise HTTPException(status_code=400, detail="Password must contain at least one letter and one digit")
    user = models.User(
        username=req.username,
        hashed_password=security.hash_password(req.password),
        role="analyst",
        email=req.email,
    )
    db.add(user)
    db.commit()
    return {"status": "created", "username": req.username, "role": req.role}

@router.get("/users")
async def list_users(current_user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """List all users (admin only)."""
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    users = db.query(models.User).all()
    return {"users": [{"username": u.username, "role": u.role, "email": u.email, "is_active": u.is_active} for u in users]}

@router.delete("/users/{username}")
async def delete_user(username: str, current_user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """Delete a user (admin only, cannot delete self)."""
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    if username == current_user.username:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete(user)
    db.commit()
    return {"status": "deleted", "username": username}

@router.post("/refresh")
async def refresh_token(current_user: models.User = Depends(get_current_user)):
    """Issue a new access token using the current valid one."""
    from app.core import security
    new_token = security.create_access_token({"sub": current_user.username, "role": current_user.role})
    return RefreshResponse(access_token=new_token, token_type="bearer")
