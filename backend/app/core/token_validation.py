from jose import JWTError, jwt
from app.core import config

async def validate_token(token: str) -> bool:
    try:
        payload = jwt.decode(token, config.SECRET_KEY, algorithms=[config.ALGORITHM])
        return payload.get("sub") is not None
    except JWTError:
        return False
