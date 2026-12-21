from concurrent.futures import ThreadPoolExecutor
import sqlite3
from contextlib import closing
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient

spec = spec_from_file_location("fastapi_app", Path(__file__).parents[1] / "examples/fastapi_app.py")
demo = module_from_spec(spec)
spec.loader.exec_module(demo)
creds = {"username": "alice", "password": "SecurePass1!"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(demo, "DB", tmp_path / "db.sqlite3")
    with TestClient(demo.app) as client:
        yield client


def test_credentials(client):
    for bad in ({"username": "!"}, {"password": "weak"}):
        assert client.post("/signup", json={**creds, **bad}).status_code == 400
    assert client.post("/login", json=creds).status_code == 401
    assert client.post("/signup", json=creds).status_code == 201
    assert client.post("/signup", json=creds).status_code == 409
    assert client.post("/login", json={**creds, "password": "wrong"}).status_code == 401


def test_session_rotation(client):
    user = client.post("/signup", json=creds).json()
    assert user == {"id": 1, "username": "alice"}
    pair = client.post("/login", json=creds).json()
    assert client.get("/me").status_code == 401
    assert client.get("/me", headers={"Authorization": "Bearer invalid"}).status_code == 401

    def profile(tokens):
        return client.get(
            "/me", headers={"Authorization": "Bearer " + tokens["access_token"]}
        ).json()

    assert profile(pair) == user
    raw = pair["refresh_token"]
    with closing(sqlite3.connect(demo.DB)) as db:
        query = "SELECT token_hash, family_id, jti FROM refresh_sessions"
        digest, family, jti = db.execute(query).fetchone()
        assert digest == demo.sessions.hash_refresh_token(raw)
        assert db.execute("SELECT password_hash FROM users").fetchone()[0].startswith("$argon2")

    def redeem(token):
        return client.post("/refresh", json={"refresh_token": token})

    assert redeem("invalid").status_code == 401
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(redeem, [raw, raw]))
    assert sorted(r.status_code for r in results) == [200, 401]
    rotated = next(r.json() for r in results if r.status_code == 200)
    assert profile(rotated) == user
    assert rotated["refresh_token"] != raw
    with closing(sqlite3.connect(demo.DB)) as db:
        [(digest, next_family, next_jti)] = db.execute(query).fetchall()
        assert digest == demo.sessions.hash_refresh_token(rotated["refresh_token"])
        assert next_family == family and next_jti != jti
    assert redeem(raw).status_code == 401
    assert redeem(rotated["refresh_token"]).status_code == 200


def test_expired_refresh_token(client):
    assert client.post("/signup", json=creds).status_code == 201
    pair = client.post("/login", json=creds).json()
    body = {"refresh_token": pair["refresh_token"]}
    with closing(sqlite3.connect(demo.DB)) as db, db:
        db.execute("UPDATE refresh_sessions SET expires_at = 0")
    assert client.post("/refresh", json=body).status_code == 401
