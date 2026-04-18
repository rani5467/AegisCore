from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from app.db import models, session
from app.core import security, config
from pydantic import BaseModel

router = APIRouter(prefix="/api/auth", tags=["auth"])

class Token(BaseModel):
    access_token: str
    token_type: str
    role: str
    plan: str

@router.post("/login", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(session.get_db)):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    if not user or not security.verify_password(form_data.password, user.hashed_password):
        # Auto-create fallback for admin/analyst if DB was empty (legacy logic)
        if db.query(models.User).count() == 0:
            admin = models.User(
                username="admin", 
                hashed_password=security.hash_password("admin123"),
                role="admin", plan="enterprise", email="admin@cyberai.local"
            )
            db.add(admin)
            db.commit()
            user = admin
            if security.verify_password(form_data.password, user.hashed_password):
                token = security.create_access_token({"sub": user.username, "role": user.role})
                return {"access_token": token, "token_type": "bearer", "role": user.role, "plan": user.plan}
        
        raise HTTPException(status_code=401, detail="Identifiants incorrects")
    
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
