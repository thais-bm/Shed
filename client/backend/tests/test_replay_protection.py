# client/backend/tests/test_replay_protection.py
import json
import sqlite3
import time

import pytest
from backend.crypto import IdentityKeyManager
from backend.session import (
    MAX_FUTURE_SKEW_SECONDS,
    REPLAY_WINDOW_SIZE,
    ReplayError,
    SecureSession,
)
from backend.storage import LocalStorage


def _par_estabelecido():
    mgr = IdentityKeyManager()
    alice_priv, alice_pub = mgr.generate_identity_key_pair()
    bob_priv, bob_pub = mgr.generate_identity_key_pair()
    alice_pub_pem = mgr.export_public_key(alice_pub)
    bob_pub_pem = mgr.export_public_key(bob_pub)

    alice, bob = SecureSession(alice_pub_pem), SecureSession(bob_pub_pem)
    alice_eph, alice_sig = alice.get_signed_public_key(alice_priv)
    bob_eph, bob_sig = bob.get_signed_public_key(bob_priv)
    alice.establish_session(bob_eph, signature=bob_sig, peer_identity_public_key_pem=bob_pub_pem)
    bob.establish_session(alice_eph, signature=alice_sig, peer_identity_public_key_pem=alice_pub_pem)
    return alice, bob


def _encrypt_envelope(sender, envelope):
    epoch = sender.key_rotations.rotate_keys(direction=sender._send_direction)
    epoch_header = b"SKR1" + epoch.to_bytes(8, "big")
    protocol = sender.key_rotations.get_protocol(epoch, direction=sender._send_direction)
    ciphertext = protocol.encrypt_message(
        json.dumps(envelope, separators=(",", ":")),
        aad=epoch_header,
    )
    return epoch_header + ciphertext


def test_mensagens_em_ordem_sao_aceitas_e_contador_avanca():
    alice, bob = _par_estabelecido()
    for i in range(1, 4):
        assert bob.decrypt(alice.encrypt(f"msg {i}")) == f"msg {i}"
    assert alice.send_seq == 3
    assert bob.recv_seq == 3


def test_replay_do_mesmo_pacote_e_rejeitado():
    alice, bob = _par_estabelecido()
    pacote = alice.encrypt("Transfere R$ 100")
    assert bob.decrypt(pacote) == "Transfere R$ 100"
    with pytest.raises(ReplayError):
        bob.decrypt(pacote)


def test_pacote_fora_de_ordem_dentro_da_janela_e_aceito():
    alice, bob = _par_estabelecido()
    p1, p2 = alice.encrypt("um"), alice.encrypt("dois")
    assert bob.decrypt(p2) == "dois"
    assert bob.decrypt(p1) == "um"
    assert bob.recv_seq == 2


def test_duplicata_fora_de_ordem_e_rejeitada():
    alice, bob = _par_estabelecido()
    p1, p2 = alice.encrypt("um"), alice.encrypt("dois")
    assert bob.decrypt(p2) == "dois"
    assert bob.decrypt(p1) == "um"
    with pytest.raises(ReplayError):
        bob.decrypt(p1)


def test_mensagem_fora_da_janela_e_rejeitada():
    alice, bob = _par_estabelecido()
    pacotes = [alice.encrypt(f"msg {seq}") for seq in range(1, REPLAY_WINDOW_SIZE + 2)]

    assert bob.decrypt(pacotes[-1]) == f"msg {REPLAY_WINDOW_SIZE + 1}"
    with pytest.raises(ReplayError):
        bob.decrypt(pacotes[0])


def test_mensagem_na_borda_mais_antiga_da_janela_e_aceita():
    alice, bob = _par_estabelecido()
    pacotes = [alice.encrypt(f"msg {seq}") for seq in range(1, REPLAY_WINDOW_SIZE + 1)]

    assert bob.decrypt(pacotes[-1]) == f"msg {REPLAY_WINDOW_SIZE}"
    assert bob.decrypt(pacotes[0]) == "msg 1"


def test_reflexao_para_o_proprio_remetente_e_rejeitada():
    alice, bob = _par_estabelecido()
    pacote = alice.encrypt("olá")
    # Chaves direcionais (Alice->Bob != Bob->Alice) já barram reflexão no HMAC antes de decifrar
    with pytest.raises(ValueError, match="HMAC"):
        alice.decrypt(pacote)


def test_timestamp_no_futuro_e_rejeitado():
    alice, bob = _par_estabelecido()
    envelope = {
        "seq": 1,
        "ts": int(time.time()) + MAX_FUTURE_SKEW_SECONDS + 3600,
        "sid": SecureSession._sender_id(alice.get_public_key()),
        "text": "do futuro",
    }
    pacote = _encrypt_envelope(alice, envelope)
    with pytest.raises(ReplayError):
        bob.decrypt(pacote)
    assert bob.recv_seq == 0
    assert bob.decrypt(alice.encrypt("sequência válida")) == "sequência válida"


def test_payload_legado_sem_separacao_direcional_e_rejeitado():
    alice, bob = _par_estabelecido()
    pacote = alice.serpent.encrypt_message("texto puro sem seq")
    with pytest.raises(ReplayError, match="legado"):
        bob.decrypt(pacote)


def test_rejeicao_nao_avanca_contador():
    alice, bob = _par_estabelecido()
    pacote = alice.encrypt("a")
    bob.decrypt(pacote)
    with pytest.raises(ReplayError):
        bob.decrypt(pacote)
    assert bob.recv_seq == 1
    assert bob.decrypt(alice.encrypt("b")) == "b"


def test_tabela_de_sessoes_legadas_e_removida_do_sqlite(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db_dir = tmp_path / "data"
    db_dir.mkdir()
    db_path = db_dir / "alice_history.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE established_sessions (contact_username TEXT, encrypted_session_key BLOB)"
        )
        conn.execute(
            "INSERT INTO established_sessions VALUES (?, ?)",
            ("bob", b"legacy-encrypted-session-key"),
        )

    LocalStorage("alice")

    with sqlite3.connect(db_path) as conn:
        table = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'established_sessions'"
        ).fetchone()
    assert table is None
