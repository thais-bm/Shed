import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from server import app, get_db
import server
import server.database as database_module
from server.auth import AuthenticationRateLimiter, INSECURE_DEVELOPMENT_SECRET
from server.database import RelayDatabase


def _identity_public_key_pem() -> str:
    public_key = ec.generate_private_key(ec.SECP384R1()).public_key()
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


@pytest.fixture()
def client(tmp_path, monkeypatch):
    test_db_path = tmp_path / "test_relay.db"
    test_db = RelayDatabase(db_path=test_db_path)
    monkeypatch.setenv("SHED_JWT_SECRET", "test-only-jwt-secret-" + "x" * 32)
    server.authentication_rate_limiter.clear()

    app.dependency_overrides[get_db] = lambda: test_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_login_uses_same_error_for_unknown_user_and_wrong_password(client):
    registration = client.post(
        "/auth/register",
        json={"username": "known-user", "password": "correct-password"},
    )
    assert registration.status_code == 201

    unknown_user = client.post(
        "/auth/login",
        json={"username": "missing-user", "password": "wrong-password"},
    )
    wrong_password = client.post(
        "/auth/login",
        json={"username": "known-user", "password": "wrong-password"},
    )

    assert unknown_user.status_code == wrong_password.status_code == 401
    assert unknown_user.json() == wrong_password.json()


def test_login_rate_limit_counts_failures_not_successes(client, monkeypatch):
    client.post(
        "/auth/register",
        json={"username": "known-user", "password": "correct-password"},
    )
    monkeypatch.setattr(server, "authentication_rate_limiter", AuthenticationRateLimiter(2, 60))

    success = client.post(
        "/auth/login",
        json={"username": "known-user", "password": "correct-password"},
    )
    unknown_user = client.post(
        "/auth/login",
        json={"username": "missing-user", "password": "wrong-password"},
    )
    wrong_password = client.post(
        "/auth/login",
        json={"username": "known-user", "password": "wrong-password"},
    )
    limited = client.post(
        "/auth/token",
        data={"username": "known-user", "password": "correct-password"},
    )

    assert success.status_code == 200
    assert unknown_user.status_code == wrong_password.status_code == 401
    assert limited.status_code == 429
    assert limited.headers["retry-after"]


def test_register_is_rate_limited_by_ip(client, monkeypatch):
    monkeypatch.setattr(server, "authentication_rate_limiter", AuthenticationRateLimiter(2, 60))

    first = client.post(
        "/auth/register",
        json={"username": "first-user", "password": "correct-password"},
    )
    second = client.post(
        "/auth/register",
        json={"username": "second-user", "password": "correct-password"},
    )
    limited = client.post(
        "/auth/register",
        json={"username": "third-user", "password": "correct-password"},
    )

    assert first.status_code == second.status_code == 201
    assert limited.status_code == 429


def test_rate_limit_does_not_lock_username_across_client_ips():
    limiter = AuthenticationRateLimiter(max_attempts=1, window_seconds=60)
    limiter.check("192.0.2.1", "same-user")
    limiter.record_failure("192.0.2.1")

    limiter.check("192.0.2.2", "same-user")


@pytest.mark.parametrize(
    "secret",
    [None, INSECURE_DEVELOPMENT_SECRET, "short-secret"],
)
def test_server_startup_requires_a_secure_jwt_secret(monkeypatch, secret):
    if secret is None:
        monkeypatch.delenv("SHED_JWT_SECRET", raising=False)
    else:
        monkeypatch.setenv("SHED_JWT_SECRET", secret)

    with pytest.raises(RuntimeError, match="SHED_JWT_SECRET"):
        with TestClient(app):
            pass


def test_register_and_login_flow(client: TestClient):
    # 1. Registro de Alice
    reg_res = client.post(
        "/auth/register",
        json={
            "username": "Alice",
            "password": "super-secret-password",
            "public_identity_key": _identity_public_key_pem(),
        },
    )
    assert reg_res.status_code == 201
    data = reg_res.json()
    assert data["username"] == "alice"
    assert "access_token" in data

    # 2. Tentativa de registro duplicado deve retornar 409
    dup_res = client.post(
        "/auth/register",
        json={"username": "alice", "password": "other-password"},
    )
    assert dup_res.status_code == 409

    # 3. Login com senha errada deve retornar 401
    bad_login = client.post(
        "/auth/login",
        json={"username": "alice", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    # 4. Login válido retorna novo JWT
    ok_login = client.post(
        "/auth/login",
        json={"username": "alice", "password": "super-secret-password"},
    )
    assert ok_login.status_code == 200
    assert "access_token" in ok_login.json()


def test_search_and_friendship_crud(client: TestClient):
    # Registra Alice e Bob
    alice_token = client.post(
        "/auth/register",
        json={"username": "alice", "password": "password1234"},
    ).json()["access_token"]

    bob_token = client.post(
        "/auth/register",
        json={"username": "bob", "password": "password1234"},
    ).json()["access_token"]

    alice_headers = {"Authorization": f"Bearer {alice_token}"}
    bob_headers = {"Authorization": f"Bearer {bob_token}"}

    # 1. Alice busca por "bo"
    search_res = client.get("/users/search?q=bo", headers=alice_headers)
    assert search_res.status_code == 200
    results = search_res.json()
    assert len(results) == 1
    assert results[0]["username"] == "bob"

    # 2. Alice envia solicitação de amizade para Bob
    req_res = client.post("/friends/request/bob", headers=alice_headers)
    assert req_res.status_code == 200
    assert req_res.json()["status"] == "PENDING"

    # 3. Bob verifica suas solicitações pendentes
    bob_friends = client.get("/friends", headers=bob_headers).json()
    assert bob_friends["pending_received"] == ["alice"]
    assert bob_friends["friends"] == []

    # 4. Bob aceita a solicitação de Alice
    acc_res = client.post("/friends/accept/alice", headers=bob_headers)
    assert acc_res.status_code == 200
    assert acc_res.json()["status"] == "ACCEPTED"

    # 5. Ambos agora aparecem como amigos confirmados
    assert client.get("/friends", headers=alice_headers).json()["friends"] == ["bob"]
    assert client.get("/friends", headers=bob_headers).json()["friends"] == ["alice"]

    # 6. Alice remove Bob da lista de amigos
    del_res = client.delete("/friends/bob", headers=alice_headers)
    assert del_res.status_code == 200
    assert client.get("/friends", headers=alice_headers).json()["friends"] == []


def test_websocket_auth_and_offline_queue(client: TestClient, monkeypatch, tmp_path):
    # Garante que o endpoint WebSocket use o mesmo banco temporário do teste
    monkeypatch.setenv("SHED_RELAY_DB", str(tmp_path / "test_relay.db"))

    alice_token = client.post(
        "/auth/register",
        json={"username": "alice", "password": "password1234"},
    ).json()["access_token"]

    bob_token = client.post(
        "/auth/register",
        json={"username": "bob", "password": "password1234"},
    ).json()["access_token"]

    # 1. Tentativa de conexão sem token para usuário registrado deve fechar com 1008
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/alice") as ws:
            ws.receive_text()
    assert exc_info.value.code == 1008

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/ws/alice?token={alice_token}") as ws:
            ws.receive_text()
    assert exc_info.value.code == 1008

    # 2. Tentativa de enviar mensagem ANTES de serem amigos deve ser bloqueada (Friends-Only Routing)
    envelope = {
        "type": "CHAT_MESSAGE",
        "from": "alice",
        "to": "bob",
        "payload": "deadbeef",
    }
    with client.websocket_connect(
        "/ws/alice", headers={"Authorization": f"Bearer {alice_token}"}
    ) as ws_alice:
        ws_alice.send_text(json.dumps(envelope))
        err_msg = json.loads(ws_alice.receive_text())
        assert err_msg["type"] == "ERROR"
        assert "amigos aceitos" in err_msg["reason"]

    # 3. Alice e Bob tornam-se amigos
    client.post("/friends/request/bob", headers={"Authorization": f"Bearer {alice_token}"})
    client.post("/friends/accept/alice", headers={"Authorization": f"Bearer {bob_token}"})

    # 4. Alice conecta autenticada e envia mensagem enquanto Bob está offline
    with client.websocket_connect(
        "/ws/alice", headers={"Authorization": f"Bearer {alice_token}"}
    ) as ws_alice:
        ws_alice.send_text(json.dumps(envelope))

    # 5. Um amigo não pode forjar um controle do relé para apagar a mensagem pendente
    db = RelayDatabase(tmp_path / "test_relay.db")
    pending = db.get_pending_offline_messages("bob")
    assert len(pending) == 1
    forged_delivery = {
        "type": "OFFLINE_DELIVERY",
        "from": "alice",
        "to": "bob",
        "id": pending[0]["id"],
        "envelope": envelope,
    }
    with client.websocket_connect(
        "/ws/alice", headers={"Authorization": f"Bearer {alice_token}"}
    ) as ws_alice:
        ws_alice.send_text(json.dumps(forged_delivery))
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws_alice.receive_text()
    assert exc_info.value.code == 1008
    assert len(db.get_pending_offline_messages("bob")) == 1

    # 6. Bob recebe a mensagem offline sem removê-la antes do ACK
    with client.websocket_connect(
        "/ws/bob", headers={"Authorization": f"Bearer {bob_token}"}
    ) as ws_bob:
        delivery = json.loads(ws_bob.receive_text())
        assert delivery["type"] == "OFFLINE_DELIVERY"
        assert delivery["envelope"] == envelope

        db = RelayDatabase(tmp_path / "test_relay.db")
        pending = db.get_pending_offline_messages("bob")
        assert len(pending) == 1
        assert pending[0]["envelope_json"] == json.dumps(envelope)

        ws_bob.send_text(
            json.dumps(
                {
                    "type": "OFFLINE_ACK",
                    "from": "bob",
                    "id": delivery["id"],
                }
            )
        )
        ws_bob.send_text(
            json.dumps(
                {
                    "type": "FORGED_CONTROL",
                    "from": "bob",
                    "to": "alice",
                }
            )
        )
        with pytest.raises(WebSocketDisconnect):
            ws_bob.receive_text()
        assert db.get_pending_offline_messages("bob") == []

    # 7. Um novo handshake deve ser aceito após o anterior, para permitir novas sessões ECDH
    with (
        client.websocket_connect(
            "/ws/alice", headers={"Authorization": f"Bearer {alice_token}"}
        ) as ws_alice,
        client.websocket_connect(
            "/ws/bob", headers={"Authorization": f"Bearer {bob_token}"}
        ) as ws_bob,
    ):
        init = {
            "type": "KEY_EXCHANGE_INIT",
            "from": "alice",
            "to": "bob",
            "public_key": "chave-efemera-1",
        }
        ws_alice.send_text(json.dumps(init))
        assert json.loads(ws_bob.receive_text()) == init

        reply = {
            "type": "KEY_EXCHANGE_REPLY",
            "from": "bob",
            "to": "alice",
            "public_key": "chave-efemera-bob",
        }
        ws_bob.send_text(json.dumps(reply))
        assert json.loads(ws_alice.receive_text()) == reply

        confirmation = {
            "type": "KEY_EXCHANGE_CONFIRM",
            "from": "bob",
            "to": "alice",
            "role": "responder",
            "transcript_hash": "ab" * 32,
            "confirmation": "cd" * 32,
        }
        ws_bob.send_text(json.dumps(confirmation))
        assert json.loads(ws_alice.receive_text()) == confirmation

        new_init = {**init, "public_key": "chave-efemera-2"}
        ws_alice.send_text(json.dumps(new_init))
        ws_alice.send_text(json.dumps({**envelope, "payload": "marker"}))
        assert json.loads(ws_bob.receive_text()) == new_init


def test_production_rejects_unencrypted_http_and_websocket(client, monkeypatch):
    monkeypatch.setenv("SHED_ENV", "production")

    response = client.get("/health")
    assert response.status_code == 400

    with TestClient(app, base_url="https://testserver") as secure_client:
        assert secure_client.get("/health").status_code == 200

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/alice") as websocket:
            websocket.receive_text()
    assert exc_info.value.code == 1008


def test_audit_log_requires_authentication(client: TestClient):
    anon = client.get("/audit-log")
    assert anon.status_code == 401

    token = client.post(
        "/auth/register",
        json={"username": "auditor", "password": "secret-password-123"},
    ).json()["access_token"]

    ok = client.get("/audit-log", headers={"Authorization": f"Bearer {token}"})
    assert ok.status_code == 200
    assert ok.json()["username"] == "auditor"


def test_relay_cors_rejects_unknown_origin(client: TestClient):
    blocked = client.get("/health", headers={"Origin": "http://evil.example"})
    assert blocked.status_code == 200
    assert "access-control-allow-origin" not in blocked.headers

    allowed = client.get("/health", headers={"Origin": "http://127.0.0.1:5173"})
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"


def test_relay_audit_logs_do_not_expose_secrets_and_parse_skr1_iv(client: TestClient, capsys):
    from server.audit import RelayAuditor

    RelayAuditor._history.clear()
    secret_login = "segredo-login-NAO-DEVE-APARECER-12345"

    reg = client.post(
        "/auth/register",
        json={"username": "segura", "password": secret_login},
    )
    assert reg.status_code == 201
    jwt_token = reg.json()["access_token"]

    # Simula pacote no formato SKR1 (4B) + época (8B) + IV (16B) + cifra (16B) + HMAC (32B)
    expected_iv = "aabbccddeeff00112233445566778899"
    payload_hex = "534b5231" + (42).to_bytes(8, "big").hex() + expected_iv + ("11" * 16) + ("22" * 32)
    RelayAuditor.log_envelope_in_transit(
        {"type": "CHAT_MESSAGE", "from": "alice", "to": "bob", "payload": payload_hex},
        delivered_online=True,
    )

    captured = capsys.readouterr()
    history_text = json.dumps(RelayAuditor.get_history(), ensure_ascii=False)
    all_logs = captured.out + captured.err + history_text

    assert secret_login not in all_logs
    assert jwt_token not in all_logs
    assert "$argon2" not in all_logs
    assert f"IV (16 bytes)       : {expected_iv}" in history_text
    assert "época=42" in history_text


def test_offline_queue_limit_expiration_and_ack(tmp_path, monkeypatch):
    monkeypatch.setattr(database_module, "MAX_OFFLINE_MESSAGES_PER_USER", 2)
    monkeypatch.setattr(database_module, "OFFLINE_MESSAGE_TTL_SECONDS", 60)
    db = RelayDatabase(tmp_path / "offline_queue.db")

    assert db.save_offline_message("bob", "alice", '{"type":"CHAT_MESSAGE"}')
    assert db.save_offline_message("bob", "carol", '{"type":"CHAT_MESSAGE"}')
    assert not db.save_offline_message("bob", "dave", '{"type":"CHAT_MESSAGE"}')

    pending = db.get_pending_offline_messages("bob")
    assert len(pending) == 2
    assert db.get_pending_offline_messages("bob") == pending
    assert not db.acknowledge_offline_message("alice", pending[0]["id"])
    assert db.get_pending_offline_messages("bob") == pending

    assert db.acknowledge_offline_message("bob", pending[0]["id"])
    assert db.save_offline_message("bob", "dave", '{"type":"CHAT_MESSAGE"}')

    with db._connect() as conn:
        conn.execute(
            """
            UPDATE offline_messages
            SET created_at = datetime('now', '-61 seconds')
            WHERE recipient_username = ?
            """,
            ("bob",),
        )
    assert db.get_pending_offline_messages("bob") == []


def test_full_offline_queue_replaces_old_handshake_with_newest(tmp_path, monkeypatch):
    monkeypatch.setattr(database_module, "MAX_OFFLINE_MESSAGES_PER_USER", 2)
    db = RelayDatabase(tmp_path / "handshake_replacement.db")

    old_handshake = json.dumps({"type": "KEY_EXCHANGE_INIT", "payload": "old"})
    chat_message = json.dumps({"type": "CHAT_MESSAGE", "payload": "keep"})
    new_handshake = json.dumps({"type": "KEY_EXCHANGE_INIT", "payload": "new"})

    assert db.save_offline_message(
        "bob", "alice", old_handshake, "KEY_EXCHANGE_INIT"
    )
    assert db.save_offline_message("bob", "carol", chat_message, "CHAT_MESSAGE")
    assert len(db.get_pending_offline_messages("bob")) == 2

    assert db.save_offline_message(
        "bob", "alice", new_handshake, "KEY_EXCHANGE_INIT"
    )

    pending = [
        json.loads(message["envelope_json"])
        for message in db.get_pending_offline_messages("bob")
    ]
    assert pending == [
        {"type": "CHAT_MESSAGE", "payload": "keep"},
        {"type": "KEY_EXCHANGE_INIT", "payload": "new"},
    ]


def test_full_queue_rejection_preserves_existing_handshake(tmp_path, monkeypatch):
    monkeypatch.setattr(database_module, "MAX_OFFLINE_MESSAGES_PER_USER", 3)
    db = RelayDatabase(tmp_path / "overfull_handshake_queue.db")

    old_handshake = json.dumps({"type": "KEY_EXCHANGE_INIT", "payload": "old"})
    assert db.save_offline_message(
        "bob", "alice", old_handshake, "KEY_EXCHANGE_INIT"
    )
    assert db.save_offline_message(
        "bob", "carol", json.dumps({"type": "CHAT_MESSAGE", "payload": "one"}), "CHAT_MESSAGE"
    )
    assert db.save_offline_message(
        "bob", "dave", json.dumps({"type": "CHAT_MESSAGE", "payload": "two"}), "CHAT_MESSAGE"
    )

    monkeypatch.setattr(database_module, "MAX_OFFLINE_MESSAGES_PER_USER", 2)
    new_handshake = json.dumps({"type": "KEY_EXCHANGE_INIT", "payload": "new"})
    assert not db.save_offline_message(
        "bob", "alice", new_handshake, "KEY_EXCHANGE_INIT"
    )

    pending = [
        json.loads(message["envelope_json"])
        for message in db.get_pending_offline_messages("bob")
    ]
    assert pending == [
        {"type": "KEY_EXCHANGE_INIT", "payload": "old"},
        {"type": "CHAT_MESSAGE", "payload": "one"},
        {"type": "CHAT_MESSAGE", "payload": "two"},
    ]


def test_websocket_refuses_new_offline_message_when_queue_is_full(client, monkeypatch):
    monkeypatch.setattr(database_module, "MAX_OFFLINE_MESSAGES_PER_USER", 1)

    alice_token = client.post(
        "/auth/register",
        json={"username": "alice", "password": "password1234"},
    ).json()["access_token"]
    bob_token = client.post(
        "/auth/register",
        json={"username": "bob", "password": "password1234"},
    ).json()["access_token"]
    client.post("/friends/request/bob", headers={"Authorization": f"Bearer {alice_token}"})
    client.post("/friends/accept/alice", headers={"Authorization": f"Bearer {bob_token}"})

    first_message = {
        "type": "CHAT_MESSAGE",
        "from": "alice",
        "to": "bob",
        "payload": "first",
    }
    second_message = {**first_message, "payload": "second"}
    with client.websocket_connect(
        "/ws/alice", headers={"Authorization": f"Bearer {alice_token}"}
    ) as ws_alice:
        ws_alice.send_text(json.dumps(first_message))
        queued = json.loads(ws_alice.receive_text())
        assert queued["type"] == "OFFLINE_QUEUED"

        ws_alice.send_text(json.dumps(second_message))
        rejected = json.loads(ws_alice.receive_text())
        assert rejected["type"] == "ERROR"
        assert rejected["code"] == "OFFLINE_QUEUE_FULL"


def test_http_and_websocket_size_limits(client):
    oversized_http = client.post(
        "/auth/login",
        content=b"x" * (256 * 1024 + 1),
        headers={"Content-Type": "application/json"},
    )
    assert oversized_http.status_code == 413

    token = client.post(
        "/auth/register",
        json={"username": "alice", "password": "password1234"},
    ).json()["access_token"]
    oversized_envelope = {
        "type": "CHAT_MESSAGE",
        "from": "alice",
        "to": "alice",
        "payload": "x" * (32 * 1024),
    }

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            "/ws/alice", headers={"Authorization": f"Bearer {token}"}
        ) as websocket:
            websocket.send_text(json.dumps(oversized_envelope))
            websocket.receive_text()
    assert exc_info.value.code == 1009

    oversized_frame = {
        **oversized_envelope,
        "payload": "x" * (64 * 1024),
    }
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            "/ws/alice", headers={"Authorization": f"Bearer {token}"}
        ) as websocket:
            websocket.send_text(json.dumps(oversized_frame))
            websocket.receive_text()
    assert exc_info.value.code == 1009


def test_register_rejects_username_over_limit(client):
    response = client.post(
        "/auth/register",
        json={"username": "a" * 33, "password": "password1234"},
    )
    assert response.status_code == 422

    token = client.post(
        "/auth/register",
        json={"username": "alice", "password": "password1234"},
    ).json()["access_token"]
    invalid_friend_path = client.post(
        f"/friends/request/{'a' * 33}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert invalid_friend_path.status_code == 422


def test_websocket_rejects_username_over_limit(client):
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/ws/{'a' * 33}") as websocket:
            websocket.receive_text()
    assert exc_info.value.code == 1008


def test_websocket_rejects_binary_frame_without_server_error(client):
    token = client.post(
        "/auth/register",
        json={"username": "alice", "password": "password1234"},
    ).json()["access_token"]

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            "/ws/alice", headers={"Authorization": f"Bearer {token}"}
        ) as websocket:
            websocket.send_bytes(b"not-json")
            websocket.receive_text()
    assert exc_info.value.code == 1003
