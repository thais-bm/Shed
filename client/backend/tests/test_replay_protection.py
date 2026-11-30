# client/backend/tests/test_replay_protection.py
import json
import sqlite3
import time

import pytest
from backend.session import (
    MAX_FUTURE_SKEW_SECONDS,
    REPLAY_WINDOW_SIZE,
    ReplayError,
    SecureSession,
)
from backend.storage import LocalStorage


def _par_estabelecido():
    alice, bob = SecureSession(), SecureSession()
    alice.establish_session(bob.get_public_key())
    bob.establish_session(alice.get_public_key())
    return alice, bob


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
    with pytest.raises(ReplayError):
        alice.decrypt(pacote)


def test_timestamp_no_futuro_e_rejeitado():
    alice, bob = _par_estabelecido()
    envelope = {
        "seq": 1,
        "ts": int(time.time()) + MAX_FUTURE_SKEW_SECONDS + 3600,
        "sid": SecureSession._sender_id(alice.get_public_key()),
        "text": "do futuro",
    }
    pacote = alice.serpent.encrypt_message(json.dumps(envelope))
    with pytest.raises(ReplayError):
        bob.decrypt(pacote)
    assert bob.recv_seq == 0
    assert bob.decrypt(alice.encrypt("sequência válida")) == "sequência válida"


def test_payload_sem_cabecalho_antireplay_e_rejeitado():
    alice, bob = _par_estabelecido()
    pacote = alice.serpent.encrypt_message("texto puro sem seq")
    with pytest.raises(ReplayError):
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
