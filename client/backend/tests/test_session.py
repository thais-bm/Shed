# client/backend/tests/test_session.py
import pytest
from backend.crypto import IdentityKeyManager
from backend.session import SecureSession


def _establish_pair(alice_identity, bob_identity):
    alice_private, alice_public_pem = alice_identity
    bob_private, bob_public_pem = bob_identity
    alice = SecureSession(alice_public_pem)
    bob = SecureSession(bob_public_pem)

    alice_ephemeral_pem, alice_signature = alice.get_signed_public_key(alice_private)
    bob_ephemeral_pem, bob_signature = bob.get_signed_public_key(bob_private)
    alice.establish_session(
        bob_ephemeral_pem,
        signature=bob_signature,
        peer_identity_public_key_pem=bob_public_pem,
    )
    bob.establish_session(
        alice_ephemeral_pem,
        signature=alice_signature,
        peer_identity_public_key_pem=alice_public_pem,
    )
    return alice, bob


def _generate_identity():
    manager = IdentityKeyManager()
    private_key, public_key = manager.generate_identity_key_pair()
    return private_key, manager.export_public_key(public_key)


def test_fluxo_completo_com_safety_number():
    """Valida sessão, Safety Number baseado em identidade e cifragem bidirecional."""
    alice_identity = _generate_identity()
    bob_identity = _generate_identity()
    alice, bob = _establish_pair(alice_identity, bob_identity)

    assert alice.is_established
    assert bob.is_established
    assert alice.private_key is None
    assert bob.private_key is None
    assert alice.ecdh is None
    assert bob.ecdh is None

    # 3. Verificação do Safety Number
    safety_alice = alice.get_safety_number()
    safety_bob = bob.get_safety_number()

    print(f"\n[DEMO] Safety Number Alice: {safety_alice}")
    print(f"[DEMO] Safety Number Bob:   {safety_bob}")

    assert safety_alice == safety_bob
    assert len(safety_alice.split()) == 6

    # 4. Envio de mensagem Alice -> Bob
    msg_alice = "Olá Bob! Conexão segura e autenticada."
    payload_alice = alice.encrypt(msg_alice)
    assert bob.decrypt(payload_alice) == msg_alice

    # 5. Resposta Bob -> Alice
    msg_bob = "Confirmado Alice! Canal Serpent + HMAC ativo."
    payload_bob = bob.encrypt(msg_bob)
    assert alice.decrypt(payload_bob) == msg_bob


def test_safety_number_e_estavel_entre_sessoes_e_muda_com_identidade():
    alice_identity = _generate_identity()
    bob_identity = _generate_identity()
    alice_first, bob_first = _establish_pair(alice_identity, bob_identity)
    alice_second, bob_second = _establish_pair(alice_identity, bob_identity)

    safety_number = alice_first.get_safety_number()
    assert safety_number == bob_first.get_safety_number()
    assert safety_number == alice_second.get_safety_number()
    assert safety_number == bob_second.get_safety_number()

    bob_new_identity = _generate_identity()
    alice_after_change, _ = _establish_pair(alice_identity, bob_new_identity)
    assert alice_after_change.get_safety_number() != safety_number


def test_safety_number_indisponivel_sem_identidades_permanentes():
    alice_identity = _generate_identity()
    bob_identity = _generate_identity()
    alice = SecureSession()
    bob = SecureSession(bob_identity[1])
    bob_ephemeral_pem, bob_signature = bob.get_signed_public_key(bob_identity[0])
    alice.establish_session(
        bob_ephemeral_pem,
        signature=bob_signature,
        peer_identity_public_key_pem=bob_identity[1],
    )

    with pytest.raises(RuntimeError, match="identidade permanentes"):
        alice.get_safety_number()


def test_encerrar_sessao_descarta_chaves_em_memoria():
    alice, bob = _establish_pair(_generate_identity(), _generate_identity())
    alice_protocol = alice.serpent
    alice_rotation_protocol = alice.key_rotations.get_protocol(
        alice.key_rotations.current_epoch(),
        direction=alice._send_direction,
    )

    alice.close()

    assert not alice.is_established
    assert alice.private_key is None
    assert alice.session_key is None
    assert alice_protocol.enc_key == b""
    assert alice_protocol.mac_key == b""
    assert alice_rotation_protocol.enc_key == b""
    assert alice_rotation_protocol.mac_key == b""
    with pytest.raises(RuntimeError):
        alice.encrypt("sessão encerrada")


def test_chave_de_sessao_antiga_nao_decifra_apos_novo_handshake():
    alice_identity = _generate_identity()
    bob_identity = _generate_identity()
    alice, bob = _establish_pair(alice_identity, bob_identity)
    pacote_antigo = alice.encrypt("mensagem antiga")

    alice_nova, bob_novo = _establish_pair(alice_identity, bob_identity)

    with pytest.raises(ValueError, match="HMAC"):
        bob_novo.decrypt(pacote_antigo)


def test_ataque_mitm_completo_com_deteccao_safety_number():
    """Simula um ataque Man-in-the-Middle (MitM) completo.

    Demonstra:
    1. Interceptação da troca de chaves públicas na rede.
    2. Quebra de confidencialidade (atacante lê a mensagem original).
    3. Quebra de integridade sem erro de HMAC (atacante adultera e recifra).
    4. Detecção conclusiva do ataque através da divergência do Safety Number.
    """
    # 1. Instâncias legítimas e o atacante na rede
    alice_identity = _generate_identity()
    bob_identity = _generate_identity()
    attacker_identity = _generate_identity()
    alice = SecureSession(alice_identity[1])
    bob = SecureSession(bob_identity[1])

    # O atacante precisa de 2 instâncias para intermediar os dois canais
    atacante_lado_alice = SecureSession(attacker_identity[1])
    atacante_lado_bob = SecureSession(attacker_identity[1])

    # 2. Interceptação do Handshake (Troca de Chaves Públicas)
    pk_alice, sig_alice = alice.get_signed_public_key(alice_identity[0])
    pk_bob, sig_bob = bob.get_signed_public_key(bob_identity[0])
    pk_attacker_alice, sig_attacker_alice = atacante_lado_alice.get_signed_public_key(
        attacker_identity[0]
    )
    pk_attacker_bob, sig_attacker_bob = atacante_lado_bob.get_signed_public_key(
        attacker_identity[0]
    )

    # Alice acha que recebeu a chave de Bob, mas recebeu a do atacante
    alice.establish_session(
        pk_attacker_alice,
        signature=sig_attacker_alice,
        peer_identity_public_key_pem=attacker_identity[1],
    )
    atacante_lado_alice.establish_session(
        pk_alice,
        signature=sig_alice,
        peer_identity_public_key_pem=alice_identity[1],
    )

    # Bob acha que recebeu a chave de Alice, mas recebeu a do atacante
    bob.establish_session(
        pk_attacker_bob,
        signature=sig_attacker_bob,
        peer_identity_public_key_pem=attacker_identity[1],
    )
    atacante_lado_bob.establish_session(
        pk_bob,
        signature=sig_bob,
        peer_identity_public_key_pem=bob_identity[1],
    )

    # 3. Alice envia mensagem confidencial
    msg_original = "Alice: Transfere R$ 100 para o Bob"
    payload_alice = alice.encrypt(msg_original)

    # 4. Atacante intercepta e decifra o pacote de Alice
    msg_interceptada = atacante_lado_alice.decrypt(payload_alice)
    assert msg_interceptada == msg_original  # Atacante conseguiu ler o segredo!

    # 5. Atacante adultera o conteúdo e recifra para Bob
    msg_adulterada = "Alice: Transfere R$ 10.000 para a conta do Hacker"
    payload_adulterado = atacante_lado_bob.encrypt(msg_adulterada)

    # 6. Bob recebe e decifra sem nenhum erro de HMAC
    msg_recebida_bob = bob.decrypt(payload_adulterado)
    assert msg_recebida_bob == msg_adulterada  # Bob foi enganado pela mensagem falsa

    # 7. A Defesa: Verificação do Safety Number fora de banda (ex: por telefone/QR Code)
    safety_alice = alice.get_safety_number()
    safety_bob = bob.get_safety_number()

    print(f"\n[ALERTA MITM]")
    print(f"Safety Number exibido para Alice: {safety_alice}")
    print(f"Safety Number exibido para Bob:   {safety_bob}")

    # A prova matemática do ataque: os números são obrigados a divergir!
    assert safety_alice != safety_bob