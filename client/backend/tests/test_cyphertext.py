import pytest
from backend.crypto import IdentityKeyManager
from backend.session import SecureSession


def test_ciphertext_adulterado_e_rejeitado():
    # Alice e Bob estabelecem uma sessão legítima e assinada (ECDSA)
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

    # Alice cria uma mensagem legítima
    pacote = alice.encrypt("Oier Bob, esta é uma mensagem secreta!")

    # [ SKR1 + época (12 B) ][ IV (16 B) ][ CIPHERTEXT ][ HMAC (32 B) ]
    pacote_adulterado = bytearray(pacote)
    pacote_adulterado[30] ^= 1

    # Bob deve detectar a adulteração através do HMAC e rejeitar antes de decifrar
    with pytest.raises(
        ValueError,
        match="Falha na validação do HMAC",
    ):
        bob.decrypt(bytes(pacote_adulterado))