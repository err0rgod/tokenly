"""Run with python examples/fastapi_app.py after following the README setup."""

import secrets
import sqlite3
from datetime import datetime, timezone
from contextlib import asynccontextmanager, closing

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from tokenly_auth import (
    JWTHandler,
    RefreshManager,
    RefreshSession,
    TokenlyError,
    InvalidCredentialsError,
    hash_password,
    verify_password,
    validate_username,
    validate_password,
)

DB = "db.sqlite3"
bearer = HTTPBearer(auto_error=False)
# A fresh key per run keeps this local, single-process demo self-contained.
tokens = JWTHandler(SECRET_KEY=secrets.token_urlsafe(32))
sessions = RefreshManager()


class Credentials(BaseModel):
    username: str
    password: str


class Refresh(BaseModel):
    refresh_token: str


@asynccontextmanager
async def lifespan(app: FastAPI):
    with closing(sqlite3.connect(DB)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS refresh_sessions (
                token_hash TEXT PRIMARY KEY, sub TEXT NOT NULL, jti TEXT NOT NULL,
                family_id TEXT NOT NULL, issued_at REAL NOT NULL, expires_at REAL NOT NULL
            );
        """)
    yield


app = FastAPI(title="Tokenly example", lifespan=lifespan)


@app.post("/signup", status_code=201)
def signup(data: Credentials):
    try:
        validate_username(data.username)
        validate_password(data.password)
        hashed = hash_password(data.password)
    except InvalidCredentialsError as exc:
        raise HTTPException(400, str(exc)) from exc
    with closing(sqlite3.connect(DB)) as db, db:
        try:
            row = db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (data.username, hashed),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "Username taken") from exc
        return {"id": row.lastrowid, "username": data.username}


def issue_pair(db, session: RefreshSession):
    db.execute(
        "INSERT INTO refresh_sessions VALUES (?, ?, ?, ?, ?, ?)",
        (
            session.token_hash,
            session.sub,
            session.jti,
            session.family_id,
            session.issued_at.timestamp(),
            session.expires_at.timestamp(),
        ),
    )
    # Only the refresh token managed by RefreshManager belongs to this session.
    return {
        "access_token": tokens.create_jwt(sub=session.sub)["access_token"],
        "refresh_token": session.raw_token,
        "token_type": "bearer",
    }


@app.post("/login")
def login(data: Credentials):
    with closing(sqlite3.connect(DB)) as db, db:
        user = db.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (data.username,)
        ).fetchone()
        if not user or not verify_password(data.password, user[1]):
            raise HTTPException(401, "Invalid credentials")
        return issue_pair(db, sessions.new_session(sub=str(user[0])))


@app.post("/refresh")
def refresh(data: Refresh):
    digest = sessions.hash_refresh_token(data.refresh_token)
    with closing(sqlite3.connect(DB)) as db, db:
        # Lock before lookup so two requests cannot redeem the same token.
        db.execute("BEGIN IMMEDIATE")
        db.row_factory = sqlite3.Row
        row = db.execute(
            "SELECT * FROM refresh_sessions WHERE token_hash = ?", (digest,)
        ).fetchone()
        if not row:
            raise HTTPException(401, "Invalid or expired refresh token")
        current = RefreshSession(
            raw_token=data.refresh_token,
            token_hash=row["token_hash"],
            sub=row["sub"],
            jti=row["jti"],
            family_id=row["family_id"],
            issued_at=datetime.fromtimestamp(row["issued_at"], timezone.utc),
            expires_at=datetime.fromtimestamp(row["expires_at"], timezone.utc),
        )
        try:
            rotated = sessions.rotate(current, data.refresh_token)
        except TokenlyError as exc:
            raise HTTPException(401, "Invalid or expired refresh token") from exc
        db.execute("DELETE FROM refresh_sessions WHERE token_hash = ?", (digest,))
        return issue_pair(db, rotated)


@app.get("/me")
def me(auth: HTTPAuthorizationCredentials = Depends(bearer)):
    try:
        user_id = tokens.verify_jwt(auth.credentials if auth else "")["sub"]
    except TokenlyError as exc:
        raise HTTPException(
            401, "Invalid access token", headers={"WWW-Authenticate": "Bearer"}
        ) from exc
    with closing(sqlite3.connect(DB)) as db:
        user = db.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        raise HTTPException(401, "Unknown user")
    return {"id": user[0], "username": user[1]}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
