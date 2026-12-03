"""
Testes de aceite dos controles de segurança (Confidencialidade, Integridade e Autenticidade).
Servem como evidência direta dos pilares exigidos no projeto.
"""

import asyncio
import base64
import json
import time

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend import relay_client, serpent_enc
from backend.api import app
from backend.audit import SecurityAuditor
from backend.crypto import IdentityKeyManager, PasswordKeyDeriver
from backend import local_auth
from backend.local_auth import get_relay_auth_headers, require_authenticated_user
from backend.session import ROTATION_EPOCH_LENGTH, ROTATION_PACKET_MAGIC, SecureSession
from backend.state import state
from backend.storage import LocalStorage


def _make_fake_jwt(subject: str) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(json.dumps({"sub": subject}).encode()).decode().rstrip("=")
    )
    return f"{header}.{payload}.fakesignature"


def _signed_pair():
    mgr = IdentityKeyManager()
    alice_priv, alice_pub = mgr.generate_identity_key_pair()
    bob_priv, bob_pub = mgr.generate_identity_key_pair()
    alice_pub_pem = mgr.export_public_key(alice_pub)
    bob_pub_pem = mgr.export_public_key(bob_pub)

    alice = SecureSession(alice_pub_pem)
    bob = SecureSession(bob_pub_pem)
    alice_eph, alice_sig = alice.get_signed_public_key(alice_priv)
    bob_eph, bob_sig = bob.get_signed_public_key(bob_priv)
    alice.establish_session(bob_eph, signature=bob_sig, peer_identity_public_key_pem=bob_pub_pem)
    bob.establish_session(alice_eph, signature=alice_sig, peer_identity_public_key_pem=alice_pub_pem)
    return alice, bob


# =============================================================================
# 1. Autenticidade: Handshake ECDH exige assinatura ECDSA válida
# =============================================================================
def test_handshake_sem_assinatura_ou_sem_identidade_e_recusado():
    mgr = IdentityKeyManager()
    alice_priv, alice_pub = mgr.generate_identity_key_pair()
    alice_pub_pem = mgr.export_public_key(alice_pub)
    alice = SecureSession(alice_pub_pem)
    bob = SecureSession()
    alice_eph, alice_sig = alice.get_signed_public_key(alice_priv)

    with pytest.raises(ValueError, match="Assinatura ECDSA ausente"):
        bob.establish_session(
            alice_eph,
            signature=None,
            peer_identity_public_key_pem=alice_pub_pem,
        )

    with pytest.raises(ValueError, match="identidade do contato ausente"):
        bob.establish_session(
            alice_eph,
            signature=alice_sig,
            peer_identity_public_key_pem=None,
        )

    assert not bob.is_established


def test_relay_handler_recusa_handshake_sem_assinatura(tmp_path, monkeypatch):
    mgr = IdentityKeyManager()
    bob_priv, bob_pub = mgr.generate_identity_key_pair()
    _, alice_pub = mgr.generate_identity_key_pair()
    bob_pub_pem = mgr.export_public_key(bob_pub).decode("utf-8")
    alice_pub_pem = mgr.export_public_key(alice_pub)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", "bob")
    monkeypatch.setattr(state, "identity_private_key", bob_priv)
    monkeypatch.setattr(state, "identity_public_key_pem", bob_pub_pem)
    monkeypatch.setattr(state, "local_storage_key", b"b" * 32)
    monkeypatch.setattr(state, "active_sessions", {})

    async def alice_identity(_):
        return alice_pub_pem

    monkeypatch.setattr(relay_client, "fetch_and_pin_peer_identity_key", alice_identity)

    attacker = SecureSession()
    unsigned_envelope = {
        "type": "KEY_EXCHANGE_INIT",
        "from": "alice",
        "to": "bob",
        "public_key": attacker.get_public_key().decode("utf-8"),
        "nonce": "00" * 32,
        "timestamp": int(time.time()),
    }

    with pytest.raises(ValueError, match="Assinatura ECDSA ausente"):
        asyncio.run(relay_client._handle_key_exchange_init(None, "alice", unsigned_envelope))

    assert "alice" not in state.active_sessions


# =============================================================================
# 2. Integridade & Confidencialidade: Encrypt-then-MAC + chaves por direção
# =============================================================================
def test_chaves_de_cifra_e_mac_sao_independentes_por_direcao():
    alice, bob = _signed_pair()
    epoch = alice.key_rotations.current_epoch()

    alice_send = alice.key_rotations.get_protocol(epoch, direction=alice._send_direction)
    bob_recv = bob.key_rotations.get_protocol(epoch, direction=bob._recv_direction)
    bob_send = bob.key_rotations.get_protocol(epoch, direction=bob._send_direction)
    alice_recv = alice.key_rotations.get_protocol(epoch, direction=alice._recv_direction)

    # Alice->Bob usa as mesmas chaves nas duas pontas
    assert alice_send.enc_key == bob_recv.enc_key
    assert alice_send.mac_key == bob_recv.mac_key

    # Bob->Alice usa chaves completamente distintas de Alice->Bob
    assert bob_send.enc_key == alice_recv.enc_key
    assert bob_send.mac_key == alice_recv.mac_key
    assert alice_send.enc_key != bob_send.enc_key
    assert alice_send.mac_key != bob_send.mac_key
    assert alice_send.enc_key != alice_send.mac_key


@pytest.mark.parametrize("region", ["header", "iv", "ciphertext"])
def test_alterar_um_bit_em_cabecalho_iv_ou_cifra_rejeita_antes_de_decifrar(monkeypatch, region):
    alice, bob = _signed_pair()
    payload = alice.encrypt("Mensagem protegida por Encrypt-then-MAC")
    header_len = len(ROTATION_PACKET_MAGIC) + ROTATION_EPOCH_LENGTH

    tampered = bytearray(payload)
    if region == "header":
        tampered[len(ROTATION_PACKET_MAGIC) + ROTATION_EPOCH_LENGTH - 1] ^= 0x01
    elif region == "iv":
        tampered[header_len] ^= 0x01
    else:
        tampered[header_len + 16] ^= 0x01

    called = {"decrypt": False}

    def fail_if_called(*args, **kwargs):
        called["decrypt"] = True
        raise AssertionError("serpent_cbc_decrypt não deveria ser chamado após falha de HMAC!")

    monkeypatch.setattr(serpent_enc, "serpent_cbc_decrypt", fail_if_called)

    with pytest.raises(ValueError, match="Falha na validação do HMAC"):
        bob.decrypt(bytes(tampered))

    assert called["decrypt"] is False


# =============================================================================
# 3. Autenticidade: API local exige Bearer token (401 anônimo / 403 outro usuário)
# =============================================================================
@pytest.mark.parametrize(
    "method,path,body",
    [
        ("POST", "/auth/logout", None),
        ("GET", "/users/search?q=bo", None),
        ("GET", "/friends", None),
        ("POST", "/friends/request/bob", None),
        ("POST", "/friends/accept/bob", None),
        ("POST", "/friends/reject/bob", None),
        ("DELETE", "/friends/bob", None),
        ("POST", "/chat/start/bob", None),
        ("POST", "/chat/send/bob", {"text": "oi"}),
        ("GET", "/chat/safety-number/bob", None),
        ("GET", "/chat/history/bob", None),
        ("GET", "/chat/audit-log", None),
    ],
)
def test_rotas_locais_exigem_token_do_usuario_ativo(monkeypatch, method, path, body):
    alice_token = _make_fake_jwt("alice")
    bob_token = _make_fake_jwt("bob")

    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "relay_jwt_token", alice_token)
    monkeypatch.setattr(state, "local_api_token", "local-token-alice")

    client = TestClient(app)

    # Sem token -> 401
    anon_res = client.request(method, path, json=body)
    assert anon_res.status_code == 401

    # Token malformado -> 401
    bad_res = client.request(
        method, path, json=body, headers={"Authorization": "Bearer token-invalido"}
    )
    assert bad_res.status_code == 401

    # Token de outro usuário (bob tentando usar a API de alice) -> 403
    other_res = client.request(
        method, path, json=body, headers={"Authorization": f"Bearer {bob_token}"}
    )
    assert other_res.status_code == 403


def test_audit_log_local_aceita_token_valido(monkeypatch):
    alice_token = _make_fake_jwt("alice")
    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "relay_jwt_token", alice_token)
    monkeypatch.setattr(state, "local_api_token", "local-token-alice")

    client = TestClient(app)
    res = client.get(
        "/chat/audit-log",
        headers={"Authorization": "Bearer local-token-alice"},
    )
    assert res.status_code == 200
    assert res.json()["username"] == "alice"
    relay_res = client.get(
        "/chat/audit-log",
        headers={"Authorization": f"Bearer {alice_token}"},
    )
    assert relay_res.status_code == 401


def test_proxy_uses_backend_relay_jwt_after_local_auth(monkeypatch):
    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "local_api_token", "local-token-alice")
    monkeypatch.setattr(state, "relay_jwt_token", "relay-jwt-alice")

    headers = get_relay_auth_headers("local-token-alice")

    assert headers == {"Authorization": "Bearer relay-jwt-alice"}


def test_login_returns_local_token_without_exposing_relay_jwt(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "username", None)
    monkeypatch.setattr(state, "local_storage_key", None)
    monkeypatch.setattr(state, "identity_private_key", None)
    monkeypatch.setattr(state, "identity_public_key_pem", None)
    monkeypatch.setattr(state, "relay_jwt_token", None)
    monkeypatch.setattr(state, "local_api_token", None)
    salt = PasswordKeyDeriver.generate_salt()
    local_key, _ = PasswordKeyDeriver.derive_master_keys(
        "alice",
        "Long test password!",
        salt=salt,
    )
    manager = IdentityKeyManager()
    private_key, public_key = manager.generate_identity_key_pair()
    public_pem = manager.export_public_key(public_key).decode("utf-8")
    LocalStorage("alice").save_my_identity(
        manager.export_private_key(private_key, local_storage_key=local_key),
        public_pem,
        kdf_salt=salt,
    )

    async def fake_relay_request(*args, **kwargs):
        return {"access_token": "relay-jwt-secret"}

    async def fake_restart_listener():
        return None

    monkeypatch.setattr(local_auth, "relay_request", fake_relay_request)
    monkeypatch.setattr(local_auth, "restart_relay_listener", fake_restart_listener)

    result = asyncio.run(local_auth.perform_local_login("alice", "Long test password!"))

    assert result["access_token"] == state.local_api_token
    assert result["access_token"] != state.relay_jwt_token
    assert state.relay_jwt_token == "relay-jwt-secret"
    assert require_authenticated_user(result["access_token"]) == "alice"
    with pytest.raises(HTTPException) as exc_info:
        require_authenticated_user("relay-jwt-secret")
    assert exc_info.value.status_code == 401


def test_logout_revokes_relay_jwt_before_clearing_local_session(monkeypatch):
    calls = []

    async def fake_relay_request(method, path, *, headers=None, **kwargs):
        calls.append((method, path, headers))
        return {"status": "Token revogado."}

    async def fake_stop_listener():
        return None

    monkeypatch.setattr(local_auth, "relay_request", fake_relay_request)
    monkeypatch.setattr(local_auth, "stop_relay_listener", fake_stop_listener)
    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "relay_jwt_token", "relay-jwt-secret")
    monkeypatch.setattr(state, "local_api_token", "local-token")
    monkeypatch.setattr(state, "local_storage_key", b"k" * 32)
    monkeypatch.setattr(state, "identity_private_key", object())
    monkeypatch.setattr(state, "identity_public_key_pem", "identity")
    monkeypatch.setattr(state, "active_sessions", {})

    result = asyncio.run(local_auth.logout_offline_mode("alice"))

    assert calls == [
        (
            "POST",
            "/auth/logout",
            {"Authorization": "Bearer relay-jwt-secret"},
        )
    ]
    assert result["relay_token_revoked"] is True
    assert "revocation_warning" not in result
    assert state.relay_jwt_token is None
    assert state.local_api_token is None
    assert state.local_storage_key is None
    assert state.identity_private_key is None


def test_local_logout_surfaces_warning_when_relay_is_unreachable(monkeypatch):
    async def unreachable_relay(*args, **kwargs):
        raise httpx.ConnectError("relay unavailable")

    async def fake_stop_listener():
        return None

    monkeypatch.setattr(local_auth, "relay_request", unreachable_relay)
    monkeypatch.setattr(local_auth, "stop_relay_listener", fake_stop_listener)
    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "relay_jwt_token", "relay-jwt-secret")
    monkeypatch.setattr(state, "local_api_token", "local-token")
    monkeypatch.setattr(state, "local_storage_key", b"k" * 32)
    monkeypatch.setattr(state, "identity_private_key", object())
    monkeypatch.setattr(state, "identity_public_key_pem", "identity")
    monkeypatch.setattr(state, "active_sessions", {})

    result = asyncio.run(local_auth.logout_offline_mode("alice"))

    assert result["relay_token_revoked"] is False
    assert "token do relé não pôde ser revogado" in result["revocation_warning"]
    assert state.relay_jwt_token is None
    assert state.local_api_token is None


# =============================================================================
# 4. Integridade: CORS restrito às origens autorizadas
# =============================================================================
def test_cors_local_bloqueia_origem_desconhecida():
    client = TestClient(app)

    blocked = client.get("/health", headers={"Origin": "http://evil.example"})
    assert blocked.status_code == 200
    assert "access-control-allow-origin" not in blocked.headers

    allowed = client.get("/health", headers={"Origin": "http://127.0.0.1:5173"})
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"


# =============================================================================
# 5. Confidencialidade: Logs sem senha, chaves brutas nem texto claro
# =============================================================================
def test_logs_de_auditoria_nao_vazam_senha_chaves_ou_texto_claro(capsys):
    SecurityAuditor._history.clear()
    secret_password = "SenhaSuperSecreta-NAO-LOGAR-999!"
    secret_message = "TextoConfidencial-NAO-DEVE-APARECER-NOS-LOGS-777!"

    salt = PasswordKeyDeriver.generate_salt()
    local_key, relay_secret = PasswordKeyDeriver.derive_master_keys(
        "alice", secret_password, salt=salt
    )
    alice, bob = _signed_pair()
    payload = alice.encrypt(secret_message)
    assert bob.decrypt(payload) == secret_message

    captured = capsys.readouterr()
    history_dump = json.dumps(SecurityAuditor.get_history(), ensure_ascii=False)
    all_logs = captured.out + captured.err + history_dump

    epoch = alice.key_rotations.current_epoch()
    send_proto = alice.key_rotations.get_protocol(epoch, direction=alice._send_direction)

    assert secret_password not in all_logs
    assert secret_message not in all_logs
    assert local_key.hex() not in all_logs
    assert relay_secret not in all_logs
    assert alice.session_key.hex() not in all_logs
    assert send_proto.enc_key.hex() not in all_logs
    assert send_proto.mac_key.hex() not in all_logs
