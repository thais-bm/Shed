import os
import stat
import sqlite3
import subprocess
import time

import pytest
from backend.crypto import IdentityKeyManager, PasswordKeyDeriver
from backend.session import SecureSession
from backend.storage import LocalStorage, PendingCiphertextLimitError


def test_local_sqlite_storage_permissions_are_restricted(tmp_path):
    db = LocalStorage("alice", db_dir=tmp_path)

    if os.name == "nt":
        result = subprocess.run(
            ["icacls", str(db.db_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        acl = result.stdout + result.stderr
        assert "BUILTIN\\Users" not in acl
        assert "NT AUTHORITY\\Authenticated Users" not in acl
        assert "Everyone" not in acl
    else:
        assert stat.S_IMODE(os.stat(tmp_path).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(db.db_path).st_mode) == 0o600


def test_chat_history_orders_messages_with_matching_timestamps_by_id(tmp_path):
    db = LocalStorage("alice", db_dir=tmp_path, local_storage_key=b"a" * 32)
    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "CREATE INDEX test_messages_timestamp_id ON messages "
            "(contact_username, timestamp ASC, id DESC)"
        )
        conn.executemany(
            "INSERT INTO messages (contact_username, is_sender, content, timestamp) "
            "VALUES (?, ?, ?, ?)",
            [
                ("bob", True, "first", "2026-12-02 12:00:00"),
                ("bob", True, "second", "2026-12-02 12:00:00"),
            ],
        )
    db.encrypt_legacy_history()

    history = db.get_chat_history("bob")

    assert [message["content"] for message in history] == ["first", "second"]


def test_chat_history_is_encrypted_and_authenticated_at_rest(tmp_path):
    local_storage_key = b"h" * 32
    db = LocalStorage("alice", db_dir=tmp_path, local_storage_key=local_storage_key)
    db.save_message("bob", True, "plain text must not appear in SQLite")

    with sqlite3.connect(db.db_path) as conn:
        stored = conn.execute("SELECT content FROM messages").fetchone()[0]
    assert isinstance(stored, bytes)
    assert b"plain text must not appear" not in stored
    assert db.get_chat_history("bob")[0]["content"] == "plain text must not appear in SQLite"

    tampered = bytearray(stored)
    tampered[-1] ^= 0x01
    with sqlite3.connect(db.db_path) as conn:
        conn.execute("UPDATE messages SET content = ?", (bytes(tampered),))
    with pytest.raises(ValueError, match="autenticação"):
        db.get_chat_history("bob")


def test_plaintext_history_is_migrated_when_vault_is_unlocked(tmp_path):
    db = LocalStorage("alice", db_dir=tmp_path)
    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "INSERT INTO messages (contact_username, is_sender, content) VALUES (?, ?, ?)",
            ("bob", True, "legacy message"),
        )

    unlocked_db = LocalStorage("alice", db_dir=tmp_path, local_storage_key=b"m" * 32)
    unlocked_db.encrypt_legacy_history()

    with sqlite3.connect(unlocked_db.db_path) as conn:
        stored = conn.execute("SELECT content FROM messages").fetchone()[0]
    assert isinstance(stored, bytes)
    assert unlocked_db.get_chat_history("bob")[0]["content"] == "legacy message"


def test_chat_history_requires_unlocked_storage_key(tmp_path):
    db = LocalStorage("alice", db_dir=tmp_path, local_storage_key=b"r" * 32)
    db.save_message("bob", True, "secret")

    with pytest.raises(RuntimeError, match="cofre local"):
        LocalStorage("alice", db_dir=tmp_path).get_chat_history("bob")


def test_safety_number_verification_is_authenticated_with_local_storage_key(tmp_path):
    local_storage_key = b"k" * 32
    db = LocalStorage(
        "alice",
        db_dir=tmp_path,
        local_storage_key=local_storage_key,
    )
    db.verify_or_pin_contact_identity("bob", "public identity key")
    safety_number = "12345 23456 34567 45678 56789 67890"

    db.record_safety_number_verification("bob", safety_number, local_storage_key)

    assert db.get_safety_number_verification(
        "bob",
        safety_number,
        local_storage_key,
    ) == (True, True)
    assert db.get_safety_number_verification(
        "bob",
        "12345 23456 34567 45678 56789 67891",
        local_storage_key,
    ) == (False, True)

    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "UPDATE trusted_identities SET verified_safety_number = ? "
            "WHERE contact_username = ?",
            ("99999 23456 34567 45678 56789 67890", "bob"),
        )

    with pytest.raises(ValueError, match="alterado"):
        db.get_safety_number_verification("bob", safety_number, local_storage_key)


def test_pending_ciphertext_queue_has_a_fixed_limit(tmp_path):
    db = LocalStorage("alice", db_dir=tmp_path)
    for _ in range(100):
        db.save_pending_ciphertext("bob", "00")

    with pytest.raises(PendingCiphertextLimitError):
        db.save_pending_ciphertext("bob", "01")

    assert len(db.get_pending_ciphertexts("bob")) == 100


def test_split_key_derivation_and_encrypted_identity_vault(tmp_path):
    """
    Valida a Ideia 3 (Split-Key Password Derivation com Argon2id + sal aleatório):
    - A senha mestre gera duas chaves independentes (local_storage_key e relay_login_secret).
    - Dois usuários (ou duas contas) com a mesma senha geram derivações diferentes graças ao sal aleatório.
    - A chave privada de identidade ECDSA fica cifrada no SQLite local com local_storage_key.
    - Uma senha incorreta não consegue abrir a chave privada local.
    """
    alice_salt = PasswordKeyDeriver.generate_salt()
    bob_salt = PasswordKeyDeriver.generate_salt()
    assert alice_salt != bob_salt

    local_key, relay_secret = PasswordKeyDeriver.derive_master_keys(
        "alice", "MinhaSenhaSecreta!", salt=alice_salt
    )

    assert len(local_key) == 32
    assert len(relay_secret) == 64
    assert "MinhaSenhaSecreta!" not in relay_secret

    # Mesmo com a mesma senha, dois usuários (com sais aleatórios distintos) geram chaves diferentes
    bob_local_key, bob_relay_secret = PasswordKeyDeriver.derive_master_keys(
        "bob", "MinhaSenhaSecreta!", salt=bob_salt
    )
    assert local_key != bob_local_key
    assert relay_secret != bob_relay_secret

    # Sem passar sal explicitamente, duas chamadas com a mesma senha também geram sais e chaves diferentes
    rand_local_1, rand_relay_1 = PasswordKeyDeriver.derive_master_keys("alice", "MinhaSenhaSecreta!")
    rand_local_2, rand_relay_2 = PasswordKeyDeriver.derive_master_keys("alice", "MinhaSenhaSecreta!")
    assert rand_local_1 != rand_local_2
    assert rand_relay_1 != rand_relay_2

    # Gera e cifra a Chave Privada de Identidade no banco local (salvando o sal do KDF)
    id_mgr = IdentityKeyManager()
    priv, pub = id_mgr.generate_identity_key_pair()
    pub_pem = id_mgr.export_public_key(pub).decode("utf-8")
    encrypted_priv_pem = id_mgr.export_private_key(priv, local_storage_key=local_key)

    db = LocalStorage("alice", db_dir=tmp_path)
    db.save_my_identity(encrypted_priv_pem, pub_pem, kdf_salt=alice_salt)

    saved = db.get_my_identity()
    assert saved is not None
    assert saved["kdf_salt"] == alice_salt

    # Senha correta com o sal salvo desbloqueia a chave privada
    reloaded_local_key, reloaded_relay_secret = PasswordKeyDeriver.derive_master_keys(
        "alice", "MinhaSenhaSecreta!", salt=saved["kdf_salt"]
    )
    assert reloaded_local_key == local_key
    assert reloaded_relay_secret == relay_secret
    loaded_priv = id_mgr.load_private_key(
        saved["encrypted_private_key_pem"], local_storage_key=reloaded_local_key
    )
    assert id_mgr.export_public_key(loaded_priv.public_key()).decode("utf-8") == pub_pem

    # Senha errada falha ao descriptografar a chave privada
    wrong_local_key, _ = PasswordKeyDeriver.derive_master_keys(
        "alice", "SenhaErrada", salt=saved["kdf_salt"]
    )
    with pytest.raises(ValueError):
        id_mgr.load_private_key(saved["encrypted_private_key_pem"], local_storage_key=wrong_local_key)


def test_signed_ecdh_handshake_prevents_mitm_key_swap():
    """
    Valida a Ideia 2 (Chaves de Identidade + Assinatura ECDSA no Handshake ECDH):
    - Alice e Bob assinam suas chaves efêmeras ECDH com suas Chaves de Identidade.
    - Se um atacante (ou Relé malicioso) tentar trocar a chave efêmera ECDH no meio do caminho,
      a verificação ECDSA bloqueia o handshake imediatamente!
    """
    id_mgr = IdentityKeyManager()
    alice_id_priv, alice_id_pub = id_mgr.generate_identity_key_pair()
    bob_id_priv, bob_id_pub = id_mgr.generate_identity_key_pair()

    alice_id_pub_pem = id_mgr.export_public_key(alice_id_pub)
    bob_id_pub_pem = id_mgr.export_public_key(bob_id_pub)

    # 1. Caminho Feliz: Handshake assinado legítimo
    alice_session = SecureSession()
    bob_session = SecureSession()

    alice_eph_pub, alice_sig = alice_session.get_signed_public_key(alice_id_priv)
    bob_eph_pub, bob_sig = bob_session.get_signed_public_key(bob_id_priv)

    bob_session.establish_session(
        peer_public_key_pem=alice_eph_pub,
        signature=alice_sig,
        peer_identity_public_key_pem=alice_id_pub_pem,
    )
    alice_session.establish_session(
        peer_public_key_pem=bob_eph_pub,
        signature=bob_sig,
        peer_identity_public_key_pem=bob_id_pub_pem,
    )

    ciphertext = alice_session.encrypt("Mensagem autenticada com ECDSA + Serpent!")
    assert bob_session.decrypt(ciphertext) == "Mensagem autenticada com ECDSA + Serpent!"

    # 2. Ataque MitM: Hacker substitui a chave pública efêmera de Alice pela dele
    hacker_session = SecureSession()
    hacker_eph_pub = hacker_session.get_public_key()

    bob_victim_session = SecureSession()
    with pytest.raises(ValueError, match="Assinatura ECDSA inválida"):
        bob_victim_session.establish_session(
            peer_public_key_pem=hacker_eph_pub,
            signature=alice_sig,  # Assinatura de Alice não bate com a chave efêmera do hacker!
            peer_identity_public_key_pem=alice_id_pub_pem,
        )


def test_tofu_pinning_detects_rogue_relay_identity_swap(tmp_path):
    """
    Valida o TOFU (Trust On First Use) no armazenamento local:
    - No primeiro contato com Alice, Bob fixa a Chave de Identidade pública dela.
    - Se o Servidor Relé tentar entregar uma Chave de Identidade falsa para Alice no futuro,
      o banco local de Bob detecta a mudança e bloqueia a conexão!
    """
    id_mgr = IdentityKeyManager()
    _, alice_real_pub = id_mgr.generate_identity_key_pair()
    _, hacker_fake_pub = id_mgr.generate_identity_key_pair()

    alice_real_pem = id_mgr.export_public_key(alice_real_pub).decode("utf-8")
    hacker_fake_pem = id_mgr.export_public_key(hacker_fake_pub).decode("utf-8")

    bob_db = LocalStorage(
        "bob",
        db_dir=tmp_path,
        local_storage_key=b"b" * 32,
    )

    # 1º contato: fixa a chave de Alice (TOFU)
    assert bob_db.verify_or_pin_contact_identity("alice", alice_real_pem) is True

    # 2º contato com a mesma chave: validado com sucesso
    assert bob_db.verify_or_pin_contact_identity("alice", alice_real_pem) is True

    # 3º contato: Relé malicioso tenta enviar a chave de identidade do hacker no lugar da de Alice
    with pytest.raises(ValueError, match="ALERTA MITM \\(TOFU\\)"):
        bob_db.verify_or_pin_contact_identity("alice", hacker_fake_pem)
    assert bob_db.get_pinned_contact_identity("alice").strip() == alice_real_pem.strip()


def test_tofu_pin_tampering_is_detected(tmp_path):
    local_storage_key = b"p" * 32
    db = LocalStorage(
        "alice",
        db_dir=tmp_path,
        local_storage_key=local_storage_key,
    )
    db.verify_or_pin_contact_identity("bob", "pinned identity")

    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "UPDATE trusted_identities SET public_identity_key_pem = ? "
            "WHERE contact_username = ?",
            ("attacker identity", "bob"),
        )

    with pytest.raises(ValueError, match="TOFU.*autenticação válida"):
        db.get_pinned_contact_identity("bob")


def test_legacy_tofu_pin_requires_explicit_retrust(tmp_path):
    local_storage_key = b"l" * 32
    db = LocalStorage(
        "alice",
        db_dir=tmp_path,
        local_storage_key=local_storage_key,
    )
    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "INSERT INTO trusted_identities "
            "(contact_username, public_identity_key_pem) VALUES (?, ?)",
            ("bob", "legacy identity"),
        )

    with pytest.raises(ValueError, match="re-confiança"):
        db.verify_or_pin_contact_identity("bob", "legacy identity")


def test_handshake_nonce_replay_guard_persists_and_authenticates_entries(tmp_path):
    local_storage_key = b"n" * 32
    nonce = os.urandom(32)
    db = LocalStorage(
        "alice",
        db_dir=tmp_path,
        local_storage_key=local_storage_key,
    )
    timestamp = int(time.time())
    assert db.record_incoming_handshake_nonce("bob", nonce, timestamp) is True

    reopened = LocalStorage(
        "alice",
        db_dir=tmp_path,
        local_storage_key=local_storage_key,
    )
    assert reopened.record_incoming_handshake_nonce("bob", nonce, timestamp) is False

    with sqlite3.connect(reopened.db_path) as conn:
        conn.execute(
            "UPDATE accepted_handshake_inits SET record_mac = ? "
            "WHERE contact_username = ?",
            (b"tampered", "bob"),
        )
    with pytest.raises(ValueError, match="anti-replay.*alterado"):
        reopened.record_incoming_handshake_nonce("bob", nonce, timestamp)
