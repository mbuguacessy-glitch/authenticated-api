from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta, timezone
from pydantic import BaseModel
from auth_models import engine, User, APIKey
import secrets
import hashlib
import os

# --- Configuration ---
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
RATE_LIMIT = 10  # max requests per minute per API key

# --- Setup ---
app = FastAPI(title="Authenticated Multi-Tenant API")
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# In-memory rate limit tracker: {key_hash: [timestamps]}
rate_limit_tracker = {}


# --- Pydantic schemas ---
class ClientCreate(BaseModel):
    client_name: str


class Token(BaseModel):
    access_token: str
    token_type: str


# --- Helper functions ---

def hash_password(password: str) -> str:
    return pwd_context.hash(password[:72])


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain[:72], hashed)


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + \
        timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def check_rate_limit(key_hash: str):
    """Allow max 10 requests per 60 seconds per API key."""
    now = datetime.now(timezone.utc).timestamp()
    window = 60  # seconds

    if key_hash not in rate_limit_tracker:
        rate_limit_tracker[key_hash] = []

    # Remove timestamps older than the window
    rate_limit_tracker[key_hash] = [
        t for t in rate_limit_tracker[key_hash]
        if now - t < window
    ]

    if len(rate_limit_tracker[key_hash]) >= RATE_LIMIT:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Max {RATE_LIMIT} requests per minute."
        )

    rate_limit_tracker[key_hash].append(now)


# --- Dependencies ---

def get_current_user(token: str = Depends(oauth2_scheme)):
    """Verify JWT token and return the current user."""
    credentials_exception = HTTPException(
        status_code=401,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"}
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
        if email is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    with Session(engine) as session:
        user = session.query(User).filter(User.email == email).first()
        if not user or not user.is_active:
            raise credentials_exception
        return {"id": user.id, "email": user.email, "role": user.role}


def get_api_client(x_api_key: str = Header(...)):
    """Verify API key, check rate limit, track usage."""
    key_hash = hash_api_key(x_api_key)

    with Session(engine) as session:
        api_key = session.query(APIKey).filter(
            APIKey.key_hash == key_hash,
            APIKey.is_active == True
        ).first()

        if not api_key:
            raise HTTPException(
                status_code=401, detail="Invalid or inactive API key")

        # Check rate limit
        check_rate_limit(key_hash)

        # Track usage
        api_key.requests += 1
        api_key.last_used = datetime.now(timezone.utc)
        session.commit()

        return {"client_name": api_key.client_name, "key_hash": key_hash}


# --- Auth endpoints ---

@app.post("/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """Admin login — returns a JWT token valid for 30 minutes."""
    with Session(engine) as session:
        user = session.query(User).filter(
            User.email == form_data.username).first()
        if not user or not verify_password(form_data.password, user.password):
            raise HTTPException(
                status_code=401, detail="Incorrect email or password")

        token = create_access_token({"sub": user.email, "role": user.role})
        return {"access_token": token, "token_type": "bearer"}


@app.post("/clients")
def create_client(
    data: ClientCreate,
    current_user: dict = Depends(get_current_user)
):
    """Admin only — create a new client and generate their API key."""
    raw_key = secrets.token_urlsafe(32)
    key_hash = hash_api_key(raw_key)

    with Session(engine) as session:
        existing = session.query(APIKey).filter(
            APIKey.client_name == data.client_name
        ).first()
        if existing:
            raise HTTPException(
                status_code=400, detail="Client already exists")

        api_key = APIKey(client_name=data.client_name, key_hash=key_hash)
        session.add(api_key)
        session.commit()

    return {
        "client_name": data.client_name,
        "api_key": raw_key,
        "message": "Store this key safely — it will not be shown again"
    }


@app.get("/clients")
def list_clients(current_user: dict = Depends(get_current_user)):
    """Admin only — list all clients and their usage stats."""
    with Session(engine) as session:
        keys = session.query(APIKey).all()
        return [
            {
                "id": k.id,
                "client_name": k.client_name,
                "is_active": k.is_active,
                "requests": k.requests,
                "last_used": k.last_used,
                "created_at": k.created_at
            }
            for k in keys
        ]


@app.delete("/clients/{client_id}")
def revoke_client(
    client_id: int,
    current_user: dict = Depends(get_current_user)
):
    """Admin only — revoke a client's API key."""
    with Session(engine) as session:
        api_key = session.get(APIKey, client_id)
        if not api_key:
            raise HTTPException(status_code=404, detail="Client not found")
        api_key.is_active = False
        session.commit()
        return {"message": f"API key for {api_key.client_name} revoked"}


# --- Protected client endpoints ---

@app.get("/data")
def get_data(client: dict = Depends(get_api_client)):
    """Protected endpoint — requires a valid API key."""
    return {
        "client": client["client_name"],
        "message": "You have access to this protected data",
        "data": ["item1", "item2", "item3"]
    }


@app.get("/health")
def health_check():
    """Public endpoint — no authentication required."""
    return {"status": "ok", "message": "API is running"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8006)
