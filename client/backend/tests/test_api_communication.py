# client/backend/tests/test_api_communication.py
"""
Teste de ponta a ponta (E2E) da comunicação via API (Alice <-> Relé <-> Bob).
Demonstra como as rotas HTTP da API Local (`routes.py`) conversam com o Relé
e trocam envelopes WebSocket assinados (ECDSA) e cifrados (Serpent-CBC + HMAC).
"""

import asyncio
import json
import sqlite3
import time
import pytest
from fastapi.testclient import TestClient

from backend.api import app
from backend.audit import SecurityAuditor
from backend import relay_client, routes
from backend.crypto import IdentityKeyManager, PasswordKeyDeriver
from backend.session import SecureSession
from backend.state import state
from backend.storage import LocalStorage, PendingCiphertextLimitError


class FakeRelayWebSocket:
    """
    Simula o canal WebSocket do Servidor Relé em memória para inspecionar
    exatamente cada envelope JSON que a API Local envia na rede.
    """

    def __init__(self) -> None:
        self.sent_envelopes: list[dict] = []

    async def send(self, raw_json: str) -> None:
        envelope = json.loads(raw_json)
        self.sent_envelopes.append(envelope)
        SecurityAuditor.log_step(
            "API",
            f"[REDE -> RELÉ] Envelope '{envelope['type']}' enviado de '{envelope['from']}' para '{envelope['to']}'",
        )

    async def close(self) -> None:
        pass


def test_relay_error_reason_cannot_inject_terminal_sequences(capsys):
    asyncio.run(
        relay_client._handle_error(
            None,
            "relay",
            {"reason": "error\x1b[2J\nforged log entry"},
        )
    )

    output = capsys.readouterr().out

    assert "\x1b[2J" not in output
    assert "error\\x1b[2J\\x0aforged log entry" in output


def test_fluxo_completo_de_comunicacao_da_api(tmp_path, monkeypatch):
    """
    Simula a conversa completa usando as rotas HTTP da API Local de Alice (`TestClient(app)`)
    comunicando com Bob através de envelopes de rede:
      1. Alice autentica e gera sua Chave de Identidade ECDSA (Split-Key).
      2. Alice chama `POST /chat/start/bob` -> API gera envelope `KEY_EXCHANGE_INIT` assinado.
      3. Bob recebe o envelope, valida a assinatura ECDSA de Alice (TOFU) e devolve `KEY_EXCHANGE_REPLY`.
      4. Alice confere `GET /chat/safety-number/bob`.
      5. Alice chama `POST /chat/send/bob` -> API cifra com Serpent + HMAC e envia `CHAT_MESSAGE`.
      6. Bob decifra o pacote da rede e responde para Alice.
      7. Alice consulta `GET /chat/history/bob` e vê toda a conversa salva no SQLite!
    """
    print("\n")
    SecurityAuditor.log_step("TESTE", "=== INICIANDO TESTE DE COMUNICAÇÃO DA API (ALICE <-> RELÉ <-> BOB) ===")

    # Isola o banco de dados SQLite em uma pasta temporária para o teste
    monkeypatch.chdir(tmp_path)

    client = TestClient(app)
    fake_ws = FakeRelayWebSocket()

    # =========================================================================
    # 1. Preparação das Identidades de Alice (API Local) e Bob (Par Remoto)
    # =========================================================================
    id_mgr = IdentityKeyManager()

    # Alice (configurada no estado da API Local)
    alice_local_key, _ = PasswordKeyDeriver.derive_master_keys("alice", "SenhaAlice123")
    alice_id_priv, alice_id_pub = id_mgr.generate_identity_key_pair()
    alice_id_pub_pem = id_mgr.export_public_key(alice_id_pub).decode("utf-8")

    state.username = "alice"
    state.relay_jwt_token = "fake-jwt-token-alice"
    state.local_api_token = "local-api-token-alice"
    state.local_storage_key = alice_local_key
    state.identity_private_key = alice_id_priv
    state.identity_public_key_pem = alice_id_pub_pem
    state.relay_websocket = fake_ws
    state.active_sessions.clear()
    auth_headers = {"Authorization": f"Bearer {state.local_api_token}"}

    # Bob (par remoto com sua própria Chave de Identidade e Sessão)
    bob_id_priv, bob_id_pub = id_mgr.generate_identity_key_pair()
    bob_id_pub_pem = id_mgr.export_public_key(bob_id_pub)
    bob_session = SecureSession(bob_id_pub_pem)
    LocalStorage(
        "alice",
        local_storage_key=state.local_storage_key,
    ).verify_or_pin_contact_identity("bob", bob_id_pub_pem.decode("utf-8"))

    # =========================================================================
    # 2. Alice inicia o chat via API: POST /chat/start/bob
    # =========================================================================
    SecurityAuditor.log_step("TESTE", "Passo 1: Alice chama POST /chat/start/bob na API Local...")
    res_start = client.post("/chat/start/bob", headers=auth_headers)
    assert res_start.status_code == 200
    assert res_start.json()["signed"] is True

    # Verifica o envelope que a API de Alice jogou no WebSocket do Relé
    init_envelope = fake_ws.sent_envelopes[-1]
    assert init_envelope["type"] == "KEY_EXCHANGE_INIT"
    assert init_envelope["from"] == "alice"
    assert init_envelope["to"] == "bob"
    assert "public_key" in init_envelope
    assert "signature" in init_envelope

    # =========================================================================
    # 3. Bob recebe KEY_EXCHANGE_INIT do Relé, valida ECDSA e responde
    # =========================================================================
    SecurityAuditor.log_step("TESTE", "Passo 2: Bob recebe KEY_EXCHANGE_INIT, valida assinatura ECDSA e responde...")
    alice_session = state.active_sessions["bob"]
    bob_ws = FakeRelayWebSocket()
    bob_local_key = b"b" * 32
    peer_identities = {
        "alice": alice_id_pub_pem.encode("utf-8"),
        "bob": bob_id_pub_pem,
    }

    async def fetch_peer_identity(peer):
        return peer_identities[peer]

    monkeypatch.setattr(relay_client, "fetch_and_pin_peer_identity_key", fetch_peer_identity)
    state.username = "bob"
    state.local_storage_key = bob_local_key
    state.identity_private_key = bob_id_priv
    state.identity_public_key_pem = bob_id_pub_pem.decode("utf-8")
    state.relay_websocket = bob_ws
    state.active_sessions = {}
    asyncio.run(relay_client._handle_key_exchange_init(bob_ws, "alice", init_envelope))
    bob_session = state.active_sessions["alice"]
    assert not bob_session.is_established

    reply_envelope = bob_ws.sent_envelopes[-1]
    state.username = "alice"
    state.local_storage_key = alice_local_key
    state.identity_private_key = alice_id_priv
    state.identity_public_key_pem = alice_id_pub_pem
    state.relay_websocket = fake_ws
    state.active_sessions = {"bob": alice_session}
    asyncio.run(relay_client._handle_key_exchange_reply(fake_ws, "bob", reply_envelope))
    assert not alice_session.is_established

    initiator_confirmation = fake_ws.sent_envelopes[-1]
    state.username = "bob"
    state.local_storage_key = bob_local_key
    state.identity_private_key = bob_id_priv
    state.identity_public_key_pem = bob_id_pub_pem.decode("utf-8")
    state.relay_websocket = bob_ws
    state.active_sessions = {"alice": bob_session}
    invalid_confirmation = {
        **initiator_confirmation,
        "confirmation": "00" * 32,
    }
    try:
        asyncio.run(
            relay_client._handle_key_exchange_confirm(
                bob_ws,
                "alice",
                invalid_confirmation,
            )
        )
    except ValueError as exc:
        assert "Confirmação de chave inválida" in str(exc)
    else:
        raise AssertionError("A confirmação de chave adulterada deveria ser recusada.")
    assert not bob_session.is_established
    asyncio.run(
        relay_client._handle_key_exchange_confirm(
            bob_ws,
            "alice",
            initiator_confirmation,
        )
    )
    responder_confirmation = bob_ws.sent_envelopes[-1]
    assert bob_session.is_established

    state.username = "alice"
    state.local_storage_key = alice_local_key
    state.identity_private_key = alice_id_priv
    state.identity_public_key_pem = alice_id_pub_pem
    state.relay_websocket = fake_ws
    state.active_sessions = {"bob": alice_session}
    asyncio.run(
        relay_client._handle_key_exchange_confirm(
            fake_ws,
            "bob",
            responder_confirmation,
        )
    )
    assert alice_session.is_established

    # Reabrir o chat com uma sessão ativa não deve iniciar outro handshake.
    res_start_again = client.post("/chat/start/bob", headers=auth_headers)
    assert res_start_again.status_code == 200
    assert res_start_again.json()["status"] == "Sessão E2EE já estabelecida."
    assert len(fake_ws.sent_envelopes) == 2

    # =========================================================================
    # 4. Alice consulta o Safety Number via API: GET /chat/safety-number/bob
    # =========================================================================
    SecurityAuditor.log_step("TESTE", "Passo 3: Alice consulta GET /chat/safety-number/bob...")
    res_safety = client.get("/chat/safety-number/bob", headers=auth_headers)
    assert res_safety.status_code == 200
    alice_safety_number = res_safety.json()["safety_number"]
    assert alice_safety_number == bob_session.get_safety_number()
    assert res_safety.json()["verified"] is False
    assert res_safety.json()["previously_verified"] is False
    SecurityAuditor.log_step("TESTE", f"Safety Number verificado: {alice_safety_number}")

    # =========================================================================
    # 5. Alice envia uma mensagem via API: POST /chat/send/bob
    # =========================================================================
    SecurityAuditor.log_step("TESTE", "Passo 4: Alice chama POST /chat/send/bob com texto em claro...")
    texto_alice = "Olá Bob! Testando o envio pela rota HTTP da API Local!"
    res_unverified = client.post(
        "/chat/send/bob",
        json={"text": texto_alice},
        headers=auth_headers,
    )
    assert res_unverified.status_code == 428
    res_verify = client.post(
        "/chat/safety-number/bob/verify",
        json={"safety_number": alice_safety_number},
        headers=auth_headers,
    )
    assert res_verify.status_code == 200
    res_send = client.post("/chat/send/bob", json={"text": texto_alice}, headers=auth_headers)
    assert res_send.status_code == 200

    # Inspeciona o pacote CHAT_MESSAGE que saiu pelo WebSocket para o Relé
    chat_envelope = fake_ws.sent_envelopes[-1]
    assert chat_envelope["type"] == "CHAT_MESSAGE"
    assert chat_envelope["from"] == "alice"
    assert chat_envelope["to"] == "bob"

    # Garante que o texto limpo NÃO está visível no envelope da rede!
    assert texto_alice not in chat_envelope["payload"]

    # Bob recebe o payload hexadecimal do Relé e decifra com Serpent + HMAC
    payload_cifrado = bytes.fromhex(chat_envelope["payload"])
    texto_decifrado_por_bob = bob_session.decrypt(payload_cifrado)
    assert texto_decifrado_por_bob == texto_alice

    # =========================================================================
    # 6. Bob envia uma resposta cifrada e Alice consulta GET /chat/history/bob
    # =========================================================================
    SecurityAuditor.log_step("TESTE", "Passo 5: Bob responde cifrado e Alice lê GET /chat/history/bob...")
    resposta_bob = "Recebido alto e claro, Alice! Tudo cifrado com Serpent!"
    pacote_bob = bob_session.encrypt(resposta_bob)

    # Alice decifra e salva no banco local (como faz o listener do WebSocket)
    texto_recebido_alice = alice_session.decrypt(pacote_bob)
    LocalStorage(
        "alice",
        local_storage_key=alice_local_key,
    ).save_message(contact_username="bob", is_sender=False, content=texto_recebido_alice)

    # Alice chama GET /chat/history/bob pela API
    res_history = client.get("/chat/history/bob", headers=auth_headers)
    assert res_history.status_code == 200
    historico = res_history.json()["history"]

    assert len(historico) == 2
    assert historico[0]["is_sender"] == 1
    assert historico[0]["content"] == texto_alice
    assert historico[1]["is_sender"] == 0
    assert historico[1]["content"] == resposta_bob

    SecurityAuditor.log_step("TESTE", "=== TESTE DE COMUNICAÇÃO DA API CONCLUÍDO COM SUCESSO! ===")


def test_novo_handshake_substitui_sessao_ativa(tmp_path, monkeypatch):
    class FakeWebSocket:
        def __init__(self):
            self.sent_envelopes = []

        async def send(self, raw_json):
            self.sent_envelopes.append(json.loads(raw_json))

    id_mgr = IdentityKeyManager()
    bob_id_priv, bob_id_pub = id_mgr.generate_identity_key_pair()
    alice_id_priv, alice_id_pub = id_mgr.generate_identity_key_pair()
    bob_id_pub_pem = id_mgr.export_public_key(bob_id_pub)
    alice_id_pub_pem = id_mgr.export_public_key(alice_id_pub)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(state, "identity_private_key", bob_id_priv)
    monkeypatch.setattr(state, "identity_public_key_pem", bob_id_pub_pem.decode("utf-8"))
    monkeypatch.setattr(state, "local_storage_key", b"b" * 32)
    monkeypatch.setattr(state, "active_sessions", {})

    async def peer_identity(_):
        return alice_id_pub_pem if state.username == "bob" else bob_id_pub_pem

    monkeypatch.setattr(relay_client, "fetch_and_pin_peer_identity_key", peer_identity)

    old_bob_session = SecureSession(bob_id_pub_pem)
    old_alice_session = SecureSession(alice_id_pub_pem)
    old_alice_eph, old_alice_sig = old_alice_session.get_signed_public_key(alice_id_priv)
    old_bob_eph, old_bob_sig = old_bob_session.get_signed_public_key(bob_id_priv)
    old_bob_session.establish_session(
        old_alice_eph, signature=old_alice_sig, peer_identity_public_key_pem=alice_id_pub_pem
    )
    old_alice_session.establish_session(
        old_bob_eph, signature=old_bob_sig, peer_identity_public_key_pem=bob_id_pub_pem
    )
    state.active_sessions["alice"] = old_bob_session

    new_alice_local_key = b"a" * 32
    new_alice_session = SecureSession(alice_id_pub_pem)
    state.username = "alice"
    state.identity_private_key = alice_id_priv
    envelope = relay_client._build_key_exchange_envelope(
        "KEY_EXCHANGE_INIT",
        "bob",
        new_alice_session,
    )
    state.username = "bob"
    state.identity_private_key = bob_id_priv
    websocket = FakeWebSocket()

    try:
        asyncio.run(relay_client._handle_key_exchange_init(websocket, "alice", envelope))

        new_bob_session = state.active_sessions["alice"]
        reply = websocket.sent_envelopes[0]
        asyncio.run(relay_client._handle_key_exchange_init(websocket, "alice", envelope))
        assert state.active_sessions["alice"] is new_bob_session
        assert websocket.sent_envelopes[-1] == reply
        with sqlite3.connect(tmp_path / "data" / "bob_history.db") as conn:
            assert conn.execute(
                "SELECT COUNT(*) FROM accepted_handshake_inits"
            ).fetchone()[0] == 1
        state.username = "alice"
        state.local_storage_key = new_alice_local_key
        state.identity_private_key = alice_id_priv
        state.identity_public_key_pem = alice_id_pub_pem.decode("utf-8")
        state.active_sessions = {"bob": new_alice_session}
        alice_websocket = FakeWebSocket()
        asyncio.run(relay_client._handle_key_exchange_reply(alice_websocket, "bob", reply))
        state.username = "bob"
        state.local_storage_key = b"b" * 32
        state.identity_private_key = bob_id_priv
        state.identity_public_key_pem = bob_id_pub_pem.decode("utf-8")
        state.active_sessions = {"alice": new_bob_session}
        asyncio.run(
            relay_client._handle_key_exchange_confirm(
                websocket,
                "alice",
                alice_websocket.sent_envelopes[-1],
            )
        )
        responder_confirmation = websocket.sent_envelopes[-1]
        state.username = "alice"
        state.local_storage_key = new_alice_local_key
        state.identity_private_key = alice_id_priv
        state.identity_public_key_pem = alice_id_pub_pem.decode("utf-8")
        state.active_sessions = {"bob": new_alice_session}
        asyncio.run(
            relay_client._handle_key_exchange_confirm(
                alice_websocket,
                "bob",
                responder_confirmation,
            )
        )

        assert old_bob_session.session_key is None
        assert new_bob_session.is_established
        assert new_alice_session.is_established
        assert new_bob_session.decrypt(new_alice_session.encrypt("nova sessão")) == "nova sessão"
    finally:
        state.clear_sessions()
        new_alice_session.close()
        if "new_bob_session" in locals():
            new_bob_session.close()
        old_alice_session.close()


def test_stale_or_misdirected_init_cannot_replace_active_session(tmp_path, monkeypatch):
    manager = IdentityKeyManager()
    bob_private, bob_public = manager.generate_identity_key_pair()
    alice_private, alice_public = manager.generate_identity_key_pair()
    bob_public_pem = manager.export_public_key(bob_public)
    alice_public_pem = manager.export_public_key(alice_public)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(state, "local_storage_key", b"b" * 32)
    monkeypatch.setattr(state, "identity_private_key", bob_private)
    monkeypatch.setattr(state, "identity_public_key_pem", bob_public_pem.decode("utf-8"))
    active_session = SecureSession(bob_public_pem)
    alice_active = SecureSession(alice_public_pem)
    alice_ephemeral, alice_signature = alice_active.get_signed_public_key(alice_private)
    active_session.establish_session(
        alice_ephemeral,
        signature=alice_signature,
        peer_identity_public_key_pem=alice_public_pem,
    )
    state.active_sessions = {"alice": active_session}

    state.username = "alice"
    state.identity_private_key = alice_private
    replayed_session = SecureSession(alice_public_pem)
    stale_init = relay_client._build_key_exchange_envelope(
        "KEY_EXCHANGE_INIT",
        "bob",
        replayed_session,
    )
    stale_fields = {
        key: value
        for key, value in stale_init.items()
        if key != "signature"
    }
    stale_fields["timestamp"] = int(time.time()) - relay_client.MAX_HANDSHAKE_AGE_SECONDS - 1
    stale_init = {
        **stale_fields,
        "signature": manager.sign_handshake_payload(
            alice_private,
            relay_client._canonical_handshake_fields(stale_fields),
        ).hex(),
    }
    wrong_recipient_init = {**stale_init, "timestamp": int(time.time()), "to": "mallory"}

    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(state, "identity_private_key", bob_private)
    monkeypatch.setattr(
        relay_client,
        "fetch_and_pin_peer_identity_key",
        lambda _: alice_public_pem,
    )

    class FakeWebSocket:
        def __init__(self):
            self.sent_envelopes = []

        async def send(self, raw_json):
            self.sent_envelopes.append(json.loads(raw_json))

    websocket = FakeWebSocket()
    with pytest.raises(ValueError, match="Handshake expirado"):
        asyncio.run(relay_client._handle_key_exchange_init(websocket, "alice", stale_init))

    with pytest.raises(ValueError, match="Participantes"):
        asyncio.run(
            relay_client._handle_key_exchange_init(
                websocket,
                "alice",
                wrong_recipient_init,
            )
        )

    assert state.active_sessions["alice"] is active_session
    assert active_session.is_established
    assert websocket.sent_envelopes == []
    replayed_session.close()
    alice_active.close()
    state.clear_sessions()


def test_new_init_replaces_an_expired_pending_session(tmp_path, monkeypatch):
    manager = IdentityKeyManager()
    alice_private, alice_public = manager.generate_identity_key_pair()
    alice_public_pem = manager.export_public_key(alice_public)

    class FakeWebSocket:
        def __init__(self):
            self.sent_envelopes = []

        async def send(self, raw_json):
            self.sent_envelopes.append(json.loads(raw_json))

    websocket = FakeWebSocket()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "identity_private_key", alice_private)
    monkeypatch.setattr(state, "identity_public_key_pem", alice_public_pem.decode("utf-8"))
    monkeypatch.setattr(state, "relay_websocket", websocket)
    old_session = SecureSession(alice_public_pem)
    old_session.handshake_role = "initiator"
    old_session.handshake_init_envelope = {
        "timestamp": int(time.time()) - relay_client.MAX_HANDSHAKE_AGE_SECONDS - 1,
    }
    monkeypatch.setattr(state, "active_sessions", {"bob": old_session})

    new_session = asyncio.run(relay_client.send_handshake_init("bob", "alice"))

    assert new_session is state.active_sessions["bob"]
    assert new_session is not old_session
    assert old_session.private_key is None
    assert websocket.sent_envelopes[0]["timestamp"] >= int(time.time())
    state.clear_sessions()


def test_offline_delivery_sends_ack_after_handler(monkeypatch):
    class AckWebSocket:
        def __init__(self) -> None:
            self.sent_messages: list[dict] = []

        async def send(self, raw_json: str) -> None:
            self.sent_messages.append(json.loads(raw_json))

    handled = []

    async def handle_message(ws, sender, envelope, relay_delivery_id=None):
        handled.append((sender, envelope))

    websocket = AckWebSocket()
    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(relay_client, "_ENVELOPE_HANDLERS", {"CHAT_MESSAGE": handle_message})

    asyncio.run(
        relay_client._handle_offline_delivery(
            websocket,
            {
                "type": "OFFLINE_DELIVERY",
                "from": "relay",
                "id": 42,
                "envelope": {
                    "type": "CHAT_MESSAGE",
                    "from": "alice",
                    "to": "bob",
                    "payload": "ciphertext",
                },
            },
        )
    )

    assert handled == [
        (
            "alice",
            {
                "type": "CHAT_MESSAGE",
                "from": "alice",
                "to": "bob",
                "payload": "ciphertext",
            },
        )
    ]
    assert websocket.sent_messages == [
        {"type": "OFFLINE_ACK", "from": "bob", "id": 42}
    ]


def test_offline_ciphertext_is_persisted_before_ack(tmp_path, monkeypatch):
    class AckWebSocket:
        def __init__(self) -> None:
            self.sent_messages: list[dict] = []

        async def send(self, raw_json: str) -> None:
            self.sent_messages.append(json.loads(raw_json))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(state, "active_sessions", {})
    websocket = AckWebSocket()
    delivery = {
        "type": "OFFLINE_DELIVERY",
        "from": "relay",
        "id": 43,
        "envelope": {
            "type": "CHAT_MESSAGE",
            "from": "alice",
            "to": "bob",
            "payload": "00",
        },
    }

    asyncio.run(relay_client._handle_offline_delivery(websocket, delivery))
    asyncio.run(relay_client._handle_offline_delivery(websocket, delivery))

    pending = LocalStorage("bob").get_pending_ciphertexts("alice")
    assert pending == [
        {"id": 1, "relay_delivery_id": 43, "payload_hex": "00"}
    ]
    assert websocket.sent_messages == [
        {"type": "OFFLINE_ACK", "from": "bob", "id": 43}
    ] * 2


def test_offline_ciphertext_queue_overflow_does_not_ack_or_drop_delivery(
    tmp_path,
    monkeypatch,
):
    class AckWebSocket:
        def __init__(self) -> None:
            self.sent_messages: list[dict] = []

        async def send(self, raw_json: str) -> None:
            self.sent_messages.append(json.loads(raw_json))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(state, "local_storage_key", b"b" * 32)
    monkeypatch.setattr(state, "active_sessions", {})
    db = LocalStorage("bob", local_storage_key=b"b" * 32)
    for _ in range(100):
        db.save_pending_ciphertext("alice", "00")

    websocket = AckWebSocket()
    delivery = {
        "type": "OFFLINE_DELIVERY",
        "from": "relay",
        "id": 44,
        "envelope": {
            "type": "CHAT_MESSAGE",
            "from": "alice",
            "to": "bob",
            "payload": "01",
        },
    }

    asyncio.run(relay_client._handle_offline_delivery(websocket, delivery))

    assert websocket.sent_messages == []
    assert len(db.get_pending_ciphertexts("alice")) == 100
    with sqlite3.connect(db.db_path) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM quarantined_messages WHERE relay_delivery_id = ?",
            (44,),
        ).fetchone()[0] == 0

    db.delete_pending_ciphertext(1)
    asyncio.run(relay_client._handle_offline_delivery(websocket, delivery))

    assert websocket.sent_messages == [
        {"type": "OFFLINE_ACK", "from": "bob", "id": 44}
    ]
    assert len(db.get_pending_ciphertexts("alice")) == 100


def test_persisted_ciphertext_is_decrypted_after_handshake(tmp_path, monkeypatch):
    manager = IdentityKeyManager()
    alice_identity_private, alice_identity_public = manager.generate_identity_key_pair()
    bob_identity_private, bob_identity_public = manager.generate_identity_key_pair()
    alice_identity_pem = manager.export_public_key(alice_identity_public)
    bob_identity_pem = manager.export_public_key(bob_identity_public)
    alice_session = SecureSession(alice_identity_pem)
    bob_session = SecureSession(bob_identity_pem)
    alice_ephemeral, alice_signature = alice_session.get_signed_public_key(alice_identity_private)
    bob_ephemeral, bob_signature = bob_session.get_signed_public_key(bob_identity_private)
    alice_session.establish_session(
        bob_ephemeral,
        signature=bob_signature,
        peer_identity_public_key_pem=bob_identity_pem,
    )
    bob_session.establish_session(
        alice_ephemeral,
        signature=alice_signature,
        peer_identity_public_key_pem=alice_identity_pem,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "bob")
    local_storage_key = b"b" * 32
    monkeypatch.setattr(state, "local_storage_key", local_storage_key)
    monkeypatch.setattr(state, "active_sessions", {"alice": bob_session})
    db = LocalStorage("bob", local_storage_key=local_storage_key)
    db.save_pending_ciphertext("alice", alice_session.encrypt("offline hello").hex())

    relay_client.flush_pending_ciphertexts("alice")

    assert db.get_pending_ciphertexts("alice") == []
    assert [message["content"] for message in db.get_chat_history("alice")] == [
        "offline hello"
    ]
    alice_session.close()
    state.clear_sessions()


def test_identity_retrust_requires_current_out_of_band_fingerprint(tmp_path, monkeypatch):
    manager = IdentityKeyManager()
    _, old_public_key = manager.generate_identity_key_pair()
    _, new_public_key = manager.generate_identity_key_pair()
    old_pem = manager.export_public_key(old_public_key).decode("utf-8").strip()
    new_pem = manager.export_public_key(new_public_key).decode("utf-8").strip()
    local_key = b"t" * 32
    safety_number = "12345 23456 34567 45678 56789 67890"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "local_api_token", "local-token-alice")
    monkeypatch.setattr(state, "relay_jwt_token", "relay-token-alice")
    monkeypatch.setattr(state, "local_storage_key", local_key)
    monkeypatch.setattr(state, "active_sessions", {})
    db = LocalStorage("alice", local_storage_key=local_key)
    db.verify_or_pin_contact_identity("bob", old_pem)
    db.record_safety_number_verification("bob", safety_number, local_key)

    async def current_peer_key(method, path, *, headers=None, **kwargs):
        assert method == "GET"
        assert path == "/users/bob/identity-key"
        assert headers == {"Authorization": "Bearer relay-token-alice"}
        return {"public_identity_key": new_pem}

    monkeypatch.setattr(routes, "relay_request", current_peer_key)
    client = TestClient(app)
    auth_headers = {"Authorization": "Bearer local-token-alice"}
    fingerprint = SecurityAuditor.fingerprint(new_pem)

    response = client.get("/chat/identity-fingerprint/bob", headers=auth_headers)
    assert response.status_code == 200
    assert response.json() == {"fingerprint": fingerprint}

    mismatch = client.post(
        "/chat/retrust/bob",
        json={"fingerprint": "0000 0000 0000 0000"},
        headers=auth_headers,
    )
    assert mismatch.status_code == 409
    assert db.get_pinned_contact_identity("bob") == old_pem

    confirmed = client.post(
        "/chat/retrust/bob",
        json={"fingerprint": fingerprint},
        headers=auth_headers,
    )
    assert confirmed.status_code == 200
    assert db.get_pinned_contact_identity("bob") == new_pem
    assert db.get_safety_number_verification("bob", safety_number, local_key) == (False, False)


def test_invalid_offline_ciphertext_is_quarantined_then_acked(tmp_path, monkeypatch):
    class AckWebSocket:
        def __init__(self) -> None:
            self.sent_messages: list[dict] = []

        async def send(self, raw_json: str) -> None:
            self.sent_messages.append(json.loads(raw_json))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(state, "active_sessions", {})
    websocket = AckWebSocket()
    delivery = {
        "type": "OFFLINE_DELIVERY",
        "from": "relay",
        "id": 44,
        "envelope": {
            "type": "CHAT_MESSAGE",
            "from": "alice",
            "to": "bob",
            "payload": "not-hex",
        },
    }

    asyncio.run(relay_client._handle_offline_delivery(websocket, delivery))

    with sqlite3.connect(LocalStorage("bob").db_path) as conn:
        quarantined = conn.execute(
            "SELECT relay_delivery_id, contact_username, envelope_type "
            "FROM quarantined_messages"
        ).fetchall()
    assert quarantined == [(44, "alice", "CHAT_MESSAGE")]
    assert websocket.sent_messages == [
        {"type": "OFFLINE_ACK", "from": "bob", "id": 44}
    ]


def test_offline_handshake_failure_is_quarantined_then_acked(tmp_path, monkeypatch):
    class AckWebSocket:
        def __init__(self) -> None:
            self.sent_messages: list[dict] = []

        async def send(self, raw_json: str) -> None:
            self.sent_messages.append(json.loads(raw_json))

    _, alice_public_key = IdentityKeyManager().generate_identity_key_pair()
    alice_public_pem = IdentityKeyManager().export_public_key(alice_public_key)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(state, "active_sessions", {})

    async def get_alice_identity(_):
        return alice_public_pem

    monkeypatch.setattr(relay_client, "fetch_and_pin_peer_identity_key", get_alice_identity)
    websocket = AckWebSocket()
    delivery = {
        "type": "OFFLINE_DELIVERY",
        "from": "relay",
        "id": 45,
        "envelope": {
            "type": "KEY_EXCHANGE_INIT",
            "from": "alice",
            "to": "bob",
            "public_key": alice_public_pem.decode("utf-8"),
        },
    }

    asyncio.run(relay_client._handle_offline_delivery(websocket, delivery))

    with sqlite3.connect(LocalStorage("bob").db_path) as conn:
        quarantined = conn.execute(
            "SELECT relay_delivery_id, contact_username, envelope_type "
            "FROM quarantined_messages"
        ).fetchall()
    assert quarantined == [(45, "alice", "KEY_EXCHANGE_INIT")]
    assert websocket.sent_messages == [
        {"type": "OFFLINE_ACK", "from": "bob", "id": 45}
    ]


def test_offline_delivery_rejects_non_relay_source_and_wrong_recipient(monkeypatch):
    class AckWebSocket:
        def __init__(self) -> None:
            self.sent_messages: list[dict] = []

        async def send(self, raw_json: str) -> None:
            self.sent_messages.append(json.loads(raw_json))

    monkeypatch.setattr(state, "username", "bob")
    websocket = AckWebSocket()
    valid_envelope = {
        "type": "CHAT_MESSAGE",
        "from": "alice",
        "to": "bob",
        "payload": "ciphertext",
    }

    for delivery in (
        {
            "type": "OFFLINE_DELIVERY",
            "from": "alice",
            "id": 42,
            "envelope": valid_envelope,
        },
        {
            "type": "OFFLINE_DELIVERY",
            "from": "relay",
            "id": 42,
            "envelope": {**valid_envelope, "to": "carol"},
        },
    ):
        try:
            asyncio.run(relay_client._handle_offline_delivery(websocket, delivery))
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid offline delivery should be rejected.")

    assert websocket.sent_messages == []


def test_local_api_rejects_oversized_http_and_invalid_username(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "local_api_token", "test-token-alice")
    auth_headers = {"Authorization": "Bearer test-token-alice"}
    client = TestClient(app)

    oversized_http = client.post(
        "/auth/login",
        content=b"x" * (256 * 1024 + 1),
        headers={"Content-Type": "application/json"},
    )
    assert oversized_http.status_code == 413

    invalid_username = client.post(
        "/auth/register",
        json={"username": "a" * 33, "password": "password123"},
    )
    assert invalid_username.status_code == 422

    invalid_contact = client.post(f"/chat/start/{'a' * 33}", headers=auth_headers)
    assert invalid_contact.status_code == 422

    oversized_message = client.post(
        "/chat/send/alice",
        json={"text": "😀" * 1000},
        headers=auth_headers,
    )
    assert oversized_message.status_code == 422
