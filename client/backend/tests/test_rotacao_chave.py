import pytest

from backend.crypto import IdentityKeyManager
from backend.key_rotations import KeyRotations
from backend.session import SecureSession


def _establish_signed_pair():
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


def test_epochs_derivam_protocolos_diferentes_e_reutilizam_cache():
    rotations = KeyRotations(b"\x01" * 32, key_rotation_interval=10, audit=False)

    protocol_epoch_1 = rotations.get_protocol(1)
    protocol_epoch_2 = rotations.get_protocol(2)

    assert rotations.current_epoch(19) == 1
    assert rotations.current_epoch(20) == 2
    assert rotations.get_protocol(1) is protocol_epoch_1
    assert protocol_epoch_1.enc_key != protocol_epoch_2.enc_key
    assert protocol_epoch_1.mac_key != protocol_epoch_2.mac_key


def test_mensagem_decifra_com_a_epoca_de_envio_apos_rotacao(monkeypatch):
    alice, bob = _establish_signed_pair()

    monkeypatch.setattr("backend.session.time.time", lambda: 5 * 3600 + 1)
    payload = alice.encrypt("mensagem enviada na época 5")

    monkeypatch.setattr("backend.session.time.time", lambda: 6 * 3600 + 1)
    assert bob.decrypt(payload) == "mensagem enviada na época 5"


def test_alterar_epoca_do_pacote_invalida_hmac(monkeypatch):
    alice, bob = _establish_signed_pair()

    monkeypatch.setattr("backend.session.time.time", lambda: 5 * 3600 + 1)
    payload = alice.encrypt("mensagem")
    header_length = 4 + 8
    altered_epoch = (6).to_bytes(8, "big")
    adulterated_payload = payload[:4] + altered_epoch + payload[header_length:]

    with pytest.raises(ValueError, match="HMAC"):
        bob.decrypt(adulterated_payload)
    assert bob.key_rotations.protocols == {}