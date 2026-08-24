from jose import JWTError, jwt
from app.core import config

async def validate_token(token: str) -> bool:
    try:
        payload = decode_token_payload(token)
        return payload is not None
    except JWTError:
        return False


def decode_token_payload(token: str):
    """Decode and return the JWT payload, or None when invalid."""
    try:
        payload = jwt.decode(token, config.SECRET_KEY,
                             algorithms=[config.ALGORITHM])
        return payload if payload.get("sub") is not None else None
    except JWTError:
        return None
