from concurrent.futures import ThreadPoolExecutor
import sqlite3
from unittest.mock import patch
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
    with patch.object(demo, "verify_password", wraps=demo.verify_password) as verify:
        missing = client.post("/login", json=creds)
        verify.assert_called_once_with(creds["password"], demo.DUMMY_HASH)
    assert missing.status_code == 401
    assert client.post("/signup", json=creds).status_code == 201
    assert client.post("/signup", json=creds).status_code == 409
    with patch.object(demo, "verify_password", wraps=demo.verify_password) as verify:
        wrong = client.post("/login", json={**creds, "password": "wrong"})
        verify.assert_called_once()
    assert wrong.status_code == 401
    assert wrong.json() == missing.json()


def redeem(client, token):
    return client.post("/refresh", json={"refresh_token": token})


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
        query = "SELECT token_hash, family_id, jti FROM refresh_sessions WHERE rotated = 0"
        digest, family, jti = db.execute(query).fetchone()
        assert digest == demo.sessions.hash_refresh_token(raw)
        assert db.execute("SELECT password_hash FROM users").fetchone()[0].startswith("$argon2")

    assert redeem(client, "invalid").status_code == 401
    rotated = redeem(client, raw).raise_for_status().json()
    assert profile(rotated) == user
    assert rotated["refresh_token"] != raw
    with closing(sqlite3.connect(demo.DB)) as db:
        [(digest, next_family, next_jti)] = db.execute(query).fetchall()
        assert digest == demo.sessions.hash_refresh_token(rotated["refresh_token"])
        assert next_family == family and next_jti != jti
    assert redeem(client, rotated["refresh_token"]).status_code == 200


def test_replay_revokes_only_the_affected_family(client):
    assert client.post("/signup", json=creds).status_code == 201
    first = client.post("/login", json=creds).json()["refresh_token"]
    independent = client.post("/login", json=creds).json()["refresh_token"]
    current = redeem(client, first).raise_for_status().json()["refresh_token"]

    # Push the rotation past the leeway window: replaying now means theft.
    with closing(sqlite3.connect(demo.DB)) as db, db:
        db.execute("UPDATE refresh_sessions SET rotated_at = 0 WHERE rotated = 1")
    assert redeem(client, first).status_code == 401
    assert redeem(client, current).status_code == 401
    with closing(sqlite3.connect(demo.DB)) as db:
        [(remaining,)] = db.execute("SELECT COUNT(*) FROM refresh_sessions").fetchall()
    assert remaining == 1  # only the independent login's family survives
    assert redeem(client, independent).status_code == 200


def test_replay_within_leeway_returns_fresh_tokens(client):
    assert client.post("/signup", json=creds).status_code == 201
    first = client.post("/login", json=creds).json()["refresh_token"]
    second = redeem(client, first).raise_for_status().json()["refresh_token"]

    # Replaying the just-rotated token inside the leeway window is a benign
    # race: the family survives and the client gets a fresh working pair.
    replay = redeem(client, first).raise_for_status().json()
    assert replay["refresh_token"] not in {first, second}
    with closing(sqlite3.connect(demo.DB)) as db:
        rows = db.execute("SELECT family_id, rotated FROM refresh_sessions").fetchall()
        assert len({family for family, _ in rows}) == 1
        assert [rotated for _, rotated in rows].count(0) == 1
    assert redeem(client, replay["refresh_token"]).status_code == 200


def test_concurrent_replay_revokes_winning_refresh_token(client, monkeypatch):
    # Zero leeway restores strict revoke-on-replay: the losing request is theft.
    monkeypatch.setattr(demo, "ROTATION_LEEWAY_SECONDS", 0)
    assert client.post("/signup", json=creds).status_code == 201
    raw = client.post("/login", json=creds).json()["refresh_token"]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda token: redeem(client, token), [raw, raw]))
    assert sorted(r.status_code for r in results) == [200, 401]
    winner = next(r.json() for r in results if r.status_code == 200)
    assert redeem(client, winner["refresh_token"]).status_code == 401


def test_concurrent_replay_within_leeway_keeps_family_alive(client):
    assert client.post("/signup", json=creds).status_code == 201
    raw = client.post("/login", json=creds).json()["refresh_token"]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda token: redeem(client, token), [raw, raw]))
    # Both requests win: the loser of the lock race re-rotates the row the
    # winner produced instead of revoking the family.
    assert sorted(r.status_code for r in results) == [200, 200]
    issued = {r.json()["refresh_token"] for r in results}
    assert len(issued) == 2
    with closing(sqlite3.connect(demo.DB)) as db:
        [(digest,)] = db.execute(
            "SELECT token_hash FROM refresh_sessions WHERE rotated = 0"
        ).fetchall()
    current = next(t for t in issued if demo.sessions.hash_refresh_token(t) == digest)
    assert redeem(client, current).status_code == 200


def test_expired_refresh_token(client):
    assert client.post("/signup", json=creds).status_code == 201
    pair = client.post("/login", json=creds).json()
    body = {"refresh_token": pair["refresh_token"]}
    with closing(sqlite3.connect(demo.DB)) as db, db:
        db.execute("UPDATE refresh_sessions SET expires_at = 0")
    assert client.post("/refresh", json=body).status_code == 401


@pytest.mark.parametrize("route", ["/signup", "/login", "/refresh"])
def test_validation_does_not_echo_secrets(client, route):
    field = "token" if route == "/refresh" else "password"
    response = client.post(route, json={field: "private-marker"})
    assert response.status_code == 422
    assert "private-marker" not in response.text
