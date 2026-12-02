from backend.crypto import IdentityKeyManager
from backend.session import SecureSession


def test_alice_e_bob_conseguem_se_comunicar():
    mgr = IdentityKeyManager()
    alice_priv, alice_pub = mgr.generate_identity_key_pair()
    bob_priv, bob_pub = mgr.generate_identity_key_pair()
    alice_pub_pem = mgr.export_public_key(alice_pub)
    bob_pub_pem = mgr.export_public_key(bob_pub)

    # Alice e Bob criam suas sessões seguras
    alice = SecureSession(alice_pub_pem)
    bob = SecureSession(bob_pub_pem)

    # Handshake ECDH autenticado com ECDSA
    alice_eph, alice_sig = alice.get_signed_public_key(alice_priv)
    bob_eph, bob_sig = bob.get_signed_public_key(bob_priv)
    alice.establish_session(bob_eph, signature=bob_sig, peer_identity_public_key_pem=bob_pub_pem)
    bob.establish_session(alice_eph, signature=alice_sig, peer_identity_public_key_pem=alice_pub_pem)

    # Alice -> Bob
    mensagem = "Oierrr Bob!"
    pacote = alice.encrypt(mensagem)
    mensagem_recebida = bob.decrypt(pacote)
    assert mensagem_recebida == mensagem

    # Bob -> Alice
    resposta = "Helllor Alice :D!"
    pacote = bob.encrypt(resposta)
    resposta_recebida = alice.decrypt(pacote)
    assert resposta_recebida == resposta