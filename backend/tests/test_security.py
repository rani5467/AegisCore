from app.core.security import hash_password, verify_password, create_access_token
from jose import jwt
from app.core import config

def test_password_hashing():
    password = "TestPass123!"
    hashed = hash_password(password)
    assert hashed != password
    assert verify_password(password, hashed)

def test_password_wrong():
    hashed = hash_password("correct_password")
    assert not verify_password("wrong_password", hashed)

def test_token_creation():
    data = {"sub": "testuser", "role": "analyst"}
    token = create_access_token(data)
    decoded = jwt.decode(token, config.SECRET_KEY, algorithms=[config.ALGORITHM])
    assert decoded["sub"] == "testuser"
    assert decoded["role"] == "analyst"
