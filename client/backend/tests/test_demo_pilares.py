"""
Demonstração didática e descritiva via terminal (pytest -s) de TODOS os pilares do Shed:
  - Trabalho 1: Criação e compartilhamento das chaves (Argon2id Split-Key, ECDSA, ECDH, TOFU, Safety Number)
  - Trabalho 2: Evidências de Confidencialidade, Integridade e Autenticidade

Como rodar na apresentação (recomendado rodar um bloco por vez para narrar com calma):
  - Bloco 1 (Trabalho 1 — Chaves):
      pytest -s tests/test_demo_pilares.py -k chaves
  - Bloco 2 (Pilar Confidencialidade):
      pytest -s tests/test_demo_pilares.py -k confidencialidade
  - Bloco 3 (Pilar Integridade):
      pytest -s tests/test_demo_pilares.py -k integridade
  - Bloco 4 (Pilar Autenticidade):
      pytest -s tests/test_demo_pilares.py -k autenticidade
  - Todos os 4 blocos em sequência:
      pytest -s tests/test_demo_pilares.py
"""

import base64
from contextlib import contextmanager
import json
import os
import sqlite3
import textwrap
import time

import pytest
from fastapi.testclient import TestClient

from backend import relay_client, serpent_enc
from backend.api import app
from backend.audit import SecurityAuditor
from backend.crypto import IdentityKeyManager, PasswordKeyDeriver
from backend.session import (
    MAX_FUTURE_SKEW_SECONDS,
    REPLAY_WINDOW_SIZE,
    ROTATION_EPOCH_LENGTH,
    ROTATION_PACKET_MAGIC,
    ReplayError,
    SecureSession,
)
from backend.state import state
from backend.storage import LocalStorage

_BOLD = "\033[1;97m"
_CYAN = "\033[1;96m"
_BLUE = "\033[1;94m"
_GREEN = "\033[1;92m"
_YELLOW = "\033[1;93m"
_MAGENTA = "\033[1;95m"
_RED = "\033[1;91m"
_DIM = "\033[2m"
_RESET = "\033[0m"


def _secao(titulo: str, subtitulo: str, pilares: str) -> None:
    print(f"\n{_CYAN}{'#' * 84}")
    print(f"  {titulo}")
    print(f"  Objetivo : {subtitulo}")
    print(f"  Pilares  : {pilares}")
    print(f"{'#' * 84}{_RESET}")


def _passo(numero: str, titulo: str, explicacao: str) -> None:
    print(f"\n{_YELLOW}{'─' * 84}")
    print(f"  PASSO {numero} — {titulo}")
    print(f"{'─' * 84}{_RESET}")
    for linha in explicacao.strip().splitlines():
        print(f"  {_DIM}{linha}{_RESET}")


def _detalhe(rotulo: str, valor: str) -> None:
    print(f"    • {_BOLD}{rotulo:<28}{_RESET}: {valor}")


def _diagrama(linhas: str) -> None:
    print(f"{_BLUE}")
    for linha in textwrap.dedent(linhas).strip("\n").splitlines():
        print(f"    {linha}")
    print(f"{_RESET}", end="")


def _ataque(descricao: str) -> None:
    print(f"  {_MAGENTA}[SIMULAÇÃO DE ATAQUE]{_RESET} {descricao}")


def _ok(mensagem: str) -> None:
    print(f"  {_GREEN}[EVIDÊNCIA VALIDADA ✓]{_RESET} {mensagem}")


def _bloqueado(mensagem: str) -> None:
    print(f"  {_RED}[ATAQUE BLOQUEADO ✗]{_RESET} {mensagem}")


def _fechamento_bloco(titulo: str, itens: list[str]) -> None:
    print(f"\n{_GREEN}{'=' * 84}")
    print(f"  RESUMO — {titulo}")
    for item in itens:
        print(f"    ✓ {item}")
    print(f"{'=' * 84}{_RESET}\n")


@contextmanager
def _silenciar_auditor():
    """Silencia logs repetitivos de setup interno para manter a narrativa do terminal limpa."""
    orig_log = SecurityAuditor.log_step
    orig_banner = SecurityAuditor.banner
    SecurityAuditor.log_step = classmethod(lambda cls, *args, **kwargs: None)
    SecurityAuditor.banner = classmethod(lambda cls, *args, **kwargs: None)
    try:
        yield
    finally:
        SecurityAuditor.log_step = orig_log
        SecurityAuditor.banner = orig_banner


def _gerar_identidade(silencioso: bool = True):
    mgr = IdentityKeyManager()
    if silencioso:
        with _silenciar_auditor():
            priv, pub = mgr.generate_identity_key_pair()
    else:
        priv, pub = mgr.generate_identity_key_pair()
    return priv, mgr.export_public_key(pub)


def _estabelecer_par_assinado(alice_id=None, bob_id=None, silencioso: bool = True):
    alice_priv, alice_pub_pem = alice_id or _gerar_identidade(silencioso=silencioso)
    bob_priv, bob_pub_pem = bob_id or _gerar_identidade(silencioso=silencioso)

    def _run():
        alice = SecureSession(alice_pub_pem)
        bob = SecureSession(bob_pub_pem)
        init_fields = {
            "type": "KEY_EXCHANGE_INIT",
            "from": "alice",
            "to": "bob",
            "public_key": alice.get_public_key().decode("utf-8"),
            "nonce": os.urandom(32).hex(),
            "timestamp": int(time.time()),
        }
        init = {
            **init_fields,
            "signature": alice.identity_manager.sign_handshake_payload(
                alice_priv,
                relay_client._canonical_handshake_fields(init_fields),
            ).hex(),
        }
        reply_fields = {
            "type": "KEY_EXCHANGE_REPLY",
            "from": "bob",
            "to": "alice",
            "public_key": bob.get_public_key().decode("utf-8"),
            "nonce": os.urandom(32).hex(),
            "initiator_nonce": init["nonce"],
            "timestamp": int(time.time()),
        }
        reply = {
            **reply_fields,
            "signature": bob.identity_manager.sign_handshake_payload(
                bob_priv,
                relay_client._canonical_handshake_fields(reply_fields),
            ).hex(),
        }
        transcript_hash = relay_client._handshake_transcript_hash(
            init,
            reply,
            alice_pub_pem,
            bob_pub_pem,
        )
        alice.establish_session(
            bob.get_public_key(),
            signature=bytes.fromhex(reply["signature"]),
            peer_identity_public_key_pem=bob_pub_pem,
            transcript_hash=transcript_hash,
            signed_payload=relay_client._canonical_handshake_fields(reply_fields),
            require_key_confirmation=True,
        )
        bob.establish_session(
            alice.get_public_key(),
            signature=bytes.fromhex(init["signature"]),
            peer_identity_public_key_pem=alice_pub_pem,
            transcript_hash=transcript_hash,
            signed_payload=relay_client._canonical_handshake_fields(init_fields),
            require_key_confirmation=True,
        )
        initiator_confirmation = alice.key_confirmation("initiator", "alice", "bob")
        assert bob.verify_key_confirmation(
            "initiator",
            "alice",
            "bob",
            initiator_confirmation,
        )
        bob.mark_key_confirmed()
        responder_confirmation = bob.key_confirmation("responder", "bob", "alice")
        assert alice.verify_key_confirmation(
            "responder",
            "bob",
            "alice",
            responder_confirmation,
        )
        alice.mark_key_confirmed()
        return alice, bob

    if silencioso:
        with _silenciar_auditor():
            alice, bob = _run()
    else:
        alice, bob = _run()
    return alice, bob, (alice_priv, alice_pub_pem), (bob_priv, bob_pub_pem)


def _make_jwt(subject: str) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"sub": subject}).encode()).decode().rstrip("=")
    return f"{header}.{payload}.assinatura-demo"


# =============================================================================
# BLOCO 1 — TRABALHO 1: CRIAÇÃO E COMPARTILHAMENTO DAS CHAVES
# =============================================================================
def test_demo_1_chaves_criacao_e_compartilhamento(tmp_path):
    _secao(
        "BLOCO 1/4 — CRIAÇÃO E COMPARTILHAMENTO DAS CHAVES",
        "Provar como as chaves nascem no dispositivo, ficam protegidas e são acordadas sem trafegar segredos.",
        "Trabalho 1 (Criação & Compartilhamento de Chaves) + Confidencialidade + Autenticidade",
    )

    # -------------------------------------------------------------------------
    # Passo 1.1: Split-Key Argon2id + sal aleatório
    # -------------------------------------------------------------------------
    _passo(
        "1.1",
        "Criação das chaves a partir da senha — Split-Key (Argon2id + HKDF-SHA256)",
        "A senha mestre do usuário NUNCA é enviada ao Servidor Relé.\n"
        "Primeiro ela passa por Argon2id (64 MiB, 3 iterações, 4 lanes) com um sal aleatório de 16 bytes\n"
        "único por conta. Depois o HKDF-SHA256 divide o segredo em duas chaves matematicamente independentes:",
    )
    _diagrama(
        """
        Senha Mestre + Sal Aleatório (16 B)
                      │
                      ▼  [Argon2id: 64 MiB | 3 iterações | 4 lanes]
               Chave Mestra (32 B)
                 ├──► HKDF("shed-local-storage-key")  ──► local_storage_key  (fica 100% LOCAL: cifra cofre SQLite)
                 └──► HKDF("shed-relay-login-secret") ──► relay_login_secret (vai ao RELÉ: vira hash Argon2id lá)
        """
    )

    senha_comum = "SenhaMestre-Demo-2026!"
    salt_alice = PasswordKeyDeriver.generate_salt()
    salt_bob = PasswordKeyDeriver.generate_salt()
    assert salt_alice != salt_bob

    # Mostra o log real do SecurityAuditor para Alice e silencia a repetição para Bob
    alice_local_key, alice_relay_secret = PasswordKeyDeriver.derive_master_keys(
        "alice", senha_comum, salt=salt_alice
    )
    with _silenciar_auditor():
        bob_local_key, bob_relay_secret = PasswordKeyDeriver.derive_master_keys(
            "bob", senha_comum, salt=salt_bob
        )

    assert alice_local_key != bob_local_key
    assert alice_relay_secret != bob_relay_secret
    assert senha_comum not in alice_relay_secret

    print("\n  Comparação (Alice e Bob escolheram EXATAMENTE a mesma senha):")
    _detalhe("Alice — Sal (fingerprint)", f"{SecurityAuditor.fingerprint(salt_alice)} (16 bytes aleatórios)")
    _detalhe("Bob   — Sal (fingerprint)", f"{SecurityAuditor.fingerprint(salt_bob)} (16 bytes aleatórios)")
    _detalhe("Alice — local_storage_key", f"{SecurityAuditor.fingerprint(alice_local_key)} (NUNCA sai do PC)")
    _detalhe("Bob   — local_storage_key", f"{SecurityAuditor.fingerprint(bob_local_key)} (diferente!)")
    _detalhe("Alice — relay_login_secret", f"{SecurityAuditor.fingerprint(alice_relay_secret)} (única parte enviada ao Relé)")
    _detalhe("Bob   — relay_login_secret", f"{SecurityAuditor.fingerprint(bob_relay_secret)} (diferente!)")
    _ok("Mesmo com a mesma senha, o sal aleatório + Argon2id gera derivações completamente diferentes.")

    # -------------------------------------------------------------------------
    # Passo 1.2: Identidade ECDSA + Cofre SQLite cifrado
    # -------------------------------------------------------------------------
    _passo(
        "1.2",
        "Identidade permanente ECDSA (SECP384R1) e cofre local cifrado no SQLite",
        "No registro, o cliente cria um par de chaves de identidade de longo prazo na curva NIST SECP384R1 (384 bits).\n"
        "A chave PÚBLICA vai ao Relé para os amigos verificarem assinaturas; a chave PRIVADA é cifrada em PKCS#8\n"
        "com a local_storage_key e salva no SQLite local junto com o sal do Argon2id (kdf_salt).",
    )

    id_mgr = IdentityKeyManager()
    alice_priv, alice_pub = id_mgr.generate_identity_key_pair()
    alice_pub_pem = id_mgr.export_public_key(alice_pub)
    encrypted_priv = id_mgr.export_private_key(alice_priv, local_storage_key=alice_local_key)
    assert b"ENCRYPTED PRIVATE KEY" in encrypted_priv

    db_alice = LocalStorage("alice", db_dir=tmp_path)
    db_alice.save_my_identity(encrypted_priv, alice_pub_pem.decode("utf-8"), kdf_salt=salt_alice)
    saved = db_alice.get_my_identity()
    assert saved is not None and saved["kdf_salt"] == salt_alice

    primeira_linha_cofre = saved["encrypted_private_key_pem"].decode("utf-8").splitlines()[0]
    _detalhe("Banco SQLite local", str(db_alice.db_path.name))
    _detalhe("Cabeçalho no banco", f"{primeira_linha_cofre} (blob cifrado, ilegível em repouso)")
    _detalhe("kdf_salt salvo no banco", f"{len(saved['kdf_salt'])} bytes (fingerprint {SecurityAuditor.fingerprint(saved['kdf_salt'])})")

    # Prova de abertura com senha certa vs falha com senha errada
    loaded = id_mgr.load_private_key(saved["encrypted_private_key_pem"], local_storage_key=alice_local_key)
    assert id_mgr.export_public_key(loaded.public_key()) == alice_pub_pem
    _ok("Senha correta derivou a mesma local_storage_key e desbloqueou a chave privada ECDSA.")

    _ataque("Tentativa de abrir o cofre SQLite local de Alice usando uma senha errada...")
    with _silenciar_auditor():
        wrong_key, _ = PasswordKeyDeriver.derive_master_keys("alice", "SenhaErrada!", salt=saved["kdf_salt"])
    with pytest.raises(ValueError):
        id_mgr.load_private_key(saved["encrypted_private_key_pem"], local_storage_key=wrong_key)
    _bloqueado("Descriptografia do cofre falhou (ValueError): sem a senha correta a chave privada é inacessível.")

    # -------------------------------------------------------------------------
    # Passo 1.3: Compartilhamento de chave via Handshake ECDH assinado com ECDSA
    # -------------------------------------------------------------------------
    _passo(
        "1.3",
        "Compartilhamento da chave de sessão — Handshake ECDH efêmero assinado com ECDSA",
        "A chave simétrica que cifra as mensagens NUNCA trafega pela rede!\n"
        "Alice e Bob criam pares EFÊMEROS ECDH (SECP384R1), assinam sua parte pública com ECDSA e trocam\n"
        "apenas as chaves públicas assinadas pelo Relé. Cada lado combina SUA privada com a PÚBLICA do outro.",
    )
    _diagrama(
        """
        [ALICE]                               [RELÉ CENTRAL]                               [BOB]
           │ 1. Gera ECDH efêmero (a, A=a·G)         │                                       │
           │ 2. Assina A com ECDSA privada           │                                       │
           ├──── KEY_EXCHANGE_INIT (A + sig_A) ─────►├──── repassa (só vê chave pública) ───►│
           │                                         │       3. Valida sig_A + TOFU          │
           │                                         │       4. Gera ECDH efêmero (b, B=b·G) │
           │                                         │       5. Assina B com ECDSA privada   │
           │◄─── repassa (só vê chave pública) ──────┤◄─── KEY_EXCHANGE_REPLY (B + sig_B) ───┤
           │ 6. Valida sig_B + TOFU                  │                                       │
           │ 7. Calcula S = a·B = a·b·G              │  NÃO TEM 'a' NEM 'b' -> NÃO SABE S!   │ 7. Calcula S = b·A = a·b·G
           ▼ 8. HKDF(S) -> chave de sessão (256 b)   │                                       ▼ 8. HKDF(S) -> mesma chave (256 b)
        """
    )

    bob_priv, bob_pub_pem = _gerar_identidade(silencioso=True)
    with _silenciar_auditor():
        alice = SecureSession(alice_pub_pem)
        bob = SecureSession(bob_pub_pem)
        alice_eph, alice_sig = alice.get_signed_public_key(alice_priv)
        bob_eph, bob_sig = bob.get_signed_public_key(bob_priv)

    _detalhe("Envelope INIT  (na rede)", f"ECDH pub Alice={SecurityAuditor.fingerprint(alice_eph)} + assinatura ECDSA ({len(alice_sig)} B)")
    _detalhe("Envelope REPLY (na rede)", f"ECDH pub Bob  ={SecurityAuditor.fingerprint(bob_eph)} + assinatura ECDSA ({len(bob_sig)} B)")

    with _silenciar_auditor():
        alice.establish_session(bob_eph, signature=bob_sig, peer_identity_public_key_pem=bob_pub_pem)
        bob.establish_session(alice_eph, signature=alice_sig, peer_identity_public_key_pem=alice_pub_pem)

    assert alice.session_key == bob.session_key
    sn_alice = alice.get_safety_number()
    sn_bob = bob.get_safety_number()
    assert sn_alice == sn_bob

    _detalhe("Chave de sessão (Alice)", f"fingerprint {SecurityAuditor.fingerprint(alice.session_key)} (256 bits, só em memória)")
    _detalhe("Chave de sessão (Bob)", f"fingerprint {SecurityAuditor.fingerprint(bob.session_key)} (IDÊNTICA sem trafegar!)")
    _detalhe("Safety Number (Alice)", sn_alice)
    _detalhe("Safety Number (Bob)", f"{sn_bob} (IDÊNTICO — conferência fora de banda)")
    _ok("Alice e Bob chegaram exatamente à mesma chave de sessão de 256 bits sem enviá-la pela rede.")

    _fechamento_bloco(
        "BLOCO 1/4 CONCLUÍDO (TRABALHO 1 — CRIAÇÃO E COMPARTILHAMENTO DE CHAVES)",
        [
            "Split-Key com Argon2id + sal aleatório de 16 B: senha nunca sai do dispositivo.",
            "Chave privada ECDSA cifrada no SQLite local; abre só com a senha correta.",
            "Handshake ECDH efêmero autenticado com ECDSA: mesma chave de sessão nas duas pontas sem trafegar.",
            "Safety Number idêntico para verificação de identidade fora de banda.",
        ],
    )


# =============================================================================
# BLOCO 2 — PILAR 1: CONFIDENCIALIDADE
# =============================================================================
def test_demo_2_pilar_confidencialidade(tmp_path, monkeypatch):
    _secao(
        "BLOCO 2/4 — PILAR DA CONFIDENCIALIDADE",
        "Provar que apenas remetente e destinatário leem as mensagens — nem o Relé, nem invasor futuro, nem os logs.",
        "Trabalho 1 (Algoritmo Serpent-CBC) + Trabalho 2 (Confidencialidade)",
    )
    SecurityAuditor._history.clear()

    # -------------------------------------------------------------------------
    # Passo 2.1: Serpent-CBC 256-bit + Raio-X do pacote em trânsito
    # -------------------------------------------------------------------------
    _passo(
        "2.1",
        "Cifragem simétrica Serpent-256 (CBC) + Raio-X do pacote visto pelo Relé",
        "Escolhemos o Serpent (finalista do AES, blocos de 128 bits, chave de 256 bits, 32 rodadas) em modo CBC\n"
        "com IV aleatório de 16 bytes a cada mensagem, acoplado a HMAC-SHA256 (Encrypt-then-MAC).\n"
        "Anatomia exata do pacote que atravessa o Servidor Relé:",
    )
    _diagrama(
        """
        ┌──────────────────────┬────────────────┬───────────────────────────┬──────────────────────┐
        │ Cabeçalho SKR1+época │ IV Aleatório   │ Texto Cifrado Serpent-CBC │ Lacre HMAC-SHA256    │
        │      12 bytes        │   16 bytes     │        N × 16 bytes       │      32 bytes        │
        └──────────────────────┴────────────────┴───────────────────────────┴──────────────────────┘
        ◄──────────────────────── Autenticado pelo HMAC-SHA256 (AAD + IV + Cifra) ─────────────────►
        """
    )

    alice, bob, alice_id, bob_id = _estabelecer_par_assinado(silencioso=True)
    texto_secreto = "MensagemConfidencial-NaoVisivelNoRele-2026"
    monkeypatch.setattr("backend.session.time.time", lambda: 5 * 3600 + 10)

    # Executa encrypt/decrypt com auditor real ativo para registrar no SecurityAuditor
    pacote = alice.encrypt(texto_secreto)
    decifrado = bob.decrypt(pacote)

    header_len = len(ROTATION_PACKET_MAGIC) + ROTATION_EPOCH_LENGTH
    magic = pacote[:4].decode("ascii")
    epoch = int.from_bytes(pacote[4:header_len], "big")
    iv = pacote[header_len : header_len + 16]
    cifra = pacote[header_len + 16 : -32]
    mac = pacote[-32:]

    assert texto_secreto.encode("utf-8") not in pacote
    assert decifrado == texto_secreto

    print("\n  Raio-X do que atravessa o Servidor Relé (visão de rede):")
    _detalhe("Tamanho total do pacote", f"{len(pacote)} bytes = 12 (cabeçalho) + 16 (IV) + {len(cifra)} (cifra) + 32 (HMAC)")
    _detalhe("Cabeçalho (AAD)", f"magic='{magic}', época={epoch}")
    _detalhe("IV aleatório (16 B)", iv.hex())
    _detalhe("Cifra Serpent-CBC", f"{cifra.hex()[:48]}... ({len(cifra)} bytes — ilegível sem a chave)")
    _detalhe("Lacre HMAC-SHA256", f"{mac.hex()[:48]}... (32 bytes)")
    _detalhe("Texto claro no pacote?", "NÃO (0 ocorrências no payload hexadecimal)")
    _ok("O Relé só enxerga bytes cifrados; Bob validou o HMAC e decifrou exatamente o texto enviado.")

    # -------------------------------------------------------------------------
    # Passo 2.2: Rotação periódica de chaves por época
    # -------------------------------------------------------------------------
    _passo(
        "2.2",
        "Rotação periódica de chaves por época (HKDF com salt=época)",
        "A cada janela de tempo (época), novas chaves filhas enc_key e mac_key são derivadas via HKDF.\n"
        "A época trafega no cabeçalho autenticado (AAD), permitindo decifrar mensagens em trânsito na virada.",
    )

    with _silenciar_auditor():
        proto_ep5 = alice.key_rotations.get_protocol(5, direction=alice._send_direction)
        proto_ep6 = alice.key_rotations.get_protocol(6, direction=alice._send_direction)
        ep5_enc_hex = proto_ep5.enc_key.hex()
        ep5_mac_hex = proto_ep5.mac_key.hex()
        assert proto_ep5.enc_key != proto_ep6.enc_key
        assert proto_ep5.mac_key != proto_ep6.mac_key

        monkeypatch.setattr("backend.session.time.time", lambda: 6 * 3600 + 10)
        pacote_ep6 = alice.encrypt("Mensagem enviada após rotação para época 6")
        assert bob.decrypt(pacote_ep6) == "Mensagem enviada após rotação para época 6"

    _detalhe("Época 5 — enc_key / mac_key", f"{SecurityAuditor.fingerprint(proto_ep5.enc_key)} / {SecurityAuditor.fingerprint(proto_ep5.mac_key)}")
    _detalhe("Época 6 — enc_key / mac_key", f"{SecurityAuditor.fingerprint(proto_ep6.enc_key)} / {SecurityAuditor.fingerprint(proto_ep6.mac_key)}")
    _ok("Ao avançar da época 5 para a época 6, as chaves de cifra e MAC mudaram automaticamente.")

    # -------------------------------------------------------------------------
    # Passo 2.3: Forward Secrecy por sessão
    # -------------------------------------------------------------------------
    _passo(
        "2.3",
        "Forward Secrecy por sessão (descarte de chaves efêmeras e zero persistência de sessão)",
        "Assim que a chave de sessão é derivada, a chave privada efêmera ECDH é descartada da memória.\n"
        "A chave de sessão NUNCA é gravada no SQLite (a tabela legada 'established_sessions' é removida).\n"
        "Ao encerrar/reiniciar a sessão, um novo handshake efêmero ocorre — tráfego antigo fica indecifrável.",
    )

    assert alice.private_key is None and bob.private_key is None
    with _silenciar_auditor():
        db_check = LocalStorage("alice_fs", db_dir=tmp_path)
    with sqlite3.connect(db_check.db_path) as conn:
        tabelas = sorted(r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())
    assert "established_sessions" not in tabelas

    with _silenciar_auditor():
        pacote_sessao_antiga = alice.encrypt("Tráfego capturado da sessão antiga")
    alice.close()
    bob.close()
    assert alice.session_key is None and bob.session_key is None
    assert proto_ep5.enc_key == b"" and proto_ep5.mac_key == b""

    _detalhe("Chave privada ECDH efêmera", "DESCARTADA (None) logo após o handshake")
    _detalhe("Tabelas no SQLite local", ", ".join(tabelas) + " (SEM 'established_sessions'!)")
    _detalhe(
        "Memória após close()",
        "referências descartadas (session_key=None, enc_key=b'', mac_key=b''); não é apagamento garantido da memória.",
    )

    _ataque("Atacante tenta decifrar um pacote capturado da sessão anterior usando a NOVA sessão...")
    _, bob_novo, _, _ = _estabelecer_par_assinado(alice_id=alice_id, bob_id=bob_id, silencioso=True)
    with pytest.raises(ValueError, match="HMAC"):
        with _silenciar_auditor():
            bob_novo.decrypt(pacote_sessao_antiga)
    _bloqueado("Sessão nova usa novo par efêmero ECDH e NÃO consegue decifrar pacotes de sessões encerradas!")

    # -------------------------------------------------------------------------
    # Passo 2.4: Logs sem segredos
    # -------------------------------------------------------------------------
    _passo(
        "2.4",
        "Logs de auditoria livres de segredos e texto claro (P0)",
        "Auditamos automaticamente o histórico completo gerado pelo SecurityAuditor durante todo este fluxo\n"
        "para garantir que nenhum texto de mensagem, chave simétrica ou segredo tenha vazado nos logs.",
    )

    logs_serializados = json.dumps(SecurityAuditor.get_history(), ensure_ascii=False)
    assert texto_secreto not in logs_serializados
    assert "Tráfego capturado da sessão antiga" not in logs_serializados
    assert ep5_enc_hex and ep5_enc_hex not in logs_serializados
    assert ep5_mac_hex and ep5_mac_hex not in logs_serializados
    _detalhe("Eventos inspecionados", f"{len(SecurityAuditor.get_history())} registros de auditoria")
    _detalhe("Texto claro encontrado?", "NÃO (omitido dos logs)")
    _detalhe("enc_key / mac_key brutas?", "NÃO (apenas fingerprints de 8 bytes)")
    _ok("Zero vazamento de texto claro ou chaves brutas nos logs de auditoria!")

    _fechamento_bloco(
        "BLOCO 2/4 CONCLUÍDO — CONFIDENCIALIDADE VALIDADA",
        [
            "Serpent-256 CBC + IV aleatório: Relé só enxerga cabeçalho, IV, cifra ilegível e HMAC.",
            "Rotação periódica de chaves por época ativa.",
            "Forward Secrecy por sessão: sem chaves efêmeras retidas e sem sessão salva em disco.",
            "Logs auditados sem senha, chaves brutas nem texto claro das mensagens.",
        ],
    )


# =============================================================================
# BLOCO 3 — PILAR 2: INTEGRIDADE
# =============================================================================
def test_demo_3_pilar_integridade(monkeypatch):
    _secao(
        "BLOCO 3/4 — PILAR DA INTEGRIDADE",
        "Provar que qualquer alteração de 1 bit, reenvio (replay), reflexão ou origem indevida é rejeitada.",
        "Trabalho 2 (Integridade: Encrypt-then-MAC, Chaves Direcionais, Anti-Replay, CORS Restrito)",
    )

    # -------------------------------------------------------------------------
    # Passo 3.1: Chaves independentes por direção
    # -------------------------------------------------------------------------
    _passo(
        "3.1",
        "Separação criptográfica de chaves por direção (Alice→Bob ≠ Bob→Alice)",
        "Mesmo dentro da mesma sessão e época, os sentidos Alice→Bob e Bob→Alice derivam pares distintos\n"
        "(enc_key, mac_key) via HKDF, impedindo reuso de chave e bloqueando reflexão logo no HMAC.",
    )

    alice, bob, _, _ = _estabelecer_par_assinado(silencioso=True)
    epoch = alice.key_rotations.current_epoch()
    with _silenciar_auditor():
        a_to_b = alice.key_rotations.get_protocol(epoch, direction=alice._send_direction)
        b_to_a = bob.key_rotations.get_protocol(epoch, direction=bob._send_direction)
        bob_recv = bob.key_rotations.get_protocol(epoch, direction=bob._recv_direction)

    assert a_to_b.enc_key == bob_recv.enc_key and a_to_b.mac_key == bob_recv.mac_key
    assert a_to_b.enc_key != b_to_a.enc_key
    assert a_to_b.mac_key != b_to_a.mac_key
    assert a_to_b.enc_key != a_to_b.mac_key

    _detalhe("Direção Alice → Bob (envio)", f"enc={SecurityAuditor.fingerprint(a_to_b.enc_key)} | mac={SecurityAuditor.fingerprint(a_to_b.mac_key)}")
    _detalhe("Direção Alice → Bob (receb)", f"enc={SecurityAuditor.fingerprint(bob_recv.enc_key)} | mac={SecurityAuditor.fingerprint(bob_recv.mac_key)} (bate!)")
    _detalhe("Direção Bob → Alice (envio)", f"enc={SecurityAuditor.fingerprint(b_to_a.enc_key)} | mac={SecurityAuditor.fingerprint(b_to_a.mac_key)} (distinta!)")
    _ok("4 chaves independentes derivadas (2 por direção); cifra nunca compartilha chave com MAC.")

    # -------------------------------------------------------------------------
    # Passo 3.2: Adulteração de 1 bit (Cabeçalho, IV e Cifra)
    # -------------------------------------------------------------------------
    _passo(
        "3.2",
        "Encrypt-then-MAC sob ataque — 1 único bit alterado em cada região do pacote",
        "Um atacante na rede intercepta o pacote de Alice e inverte APENAS 1 bit (XOR 0x01) em três testes:\n"
        "(a) no cabeçalho SKR1+época, (b) no IV de 16 bytes e (c) no texto cifrado Serpent.\n"
        "Instalamos também um sentinela em serpent_cbc_decrypt para PROVAR que a cifra nem é tocada.",
    )

    with _silenciar_auditor():
        pacote = alice.encrypt("Transferir R$ 100 para Bob")
    header_len = len(ROTATION_PACKET_MAGIC) + ROTATION_EPOCH_LENGTH

    chamou_serpent = {"chamado": False}
    orig_decrypt = serpent_enc.serpent_cbc_decrypt

    def _sentinela(*args, **kwargs):
        chamou_serpent["chamado"] = True
        return orig_decrypt(*args, **kwargs)

    monkeypatch.setattr(serpent_enc, "serpent_cbc_decrypt", _sentinela)

    for regiao, pos in [
        ("Cabeçalho (SKR1+época)", header_len - 1),
        ("IV aleatório (16 B)", header_len),
        ("Texto cifrado (Serpent)", header_len + 16),
    ]:
        adulterado = bytearray(pacote)
        byte_antes = adulterado[pos]
        adulterado[pos] ^= 0x01
        _ataque(f"Invertendo 1 bit na região '{regiao}' (byte[{pos}]: 0x{byte_antes:02x} → 0x{adulterado[pos]:02x})")
        with pytest.raises(ValueError, match="Falha na validação do HMAC"):
            with _silenciar_auditor():
                bob.decrypt(bytes(adulterado))
        _bloqueado(f"HMAC-SHA256 falhou imediatamente em '{regiao}'! Pacote descartado.")

    assert chamou_serpent["chamado"] is False
    monkeypatch.setattr(serpent_enc, "serpent_cbc_decrypt", orig_decrypt)
    _ok("Prova de Encrypt-then-MAC: serpent_cbc_decrypt foi chamado 0 vezes em pacotes adulterados!")

    # -------------------------------------------------------------------------
    # Passo 3.3: Proteção Anti-Replay (janela deslizante de 64)
    # -------------------------------------------------------------------------
    _passo(
        "3.3",
        "Proteção contra Replay Attack (seq + ts + sid dentro do payload autenticado + janela de 64)",
        "Cada mensagem carrega DENTRO da cifra: seq (contador crescente), ts (timestamp) e sid (ID do remetente).\n"
        "Testamos entrega fora de ordem legítima, replay duplicado, reflexão, estouro de janela e timestamp futuro:",
    )

    with _silenciar_auditor():
        p1 = alice.encrypt("Mensagem #1")
        p2 = alice.encrypt("Mensagem #2")
        assert bob.decrypt(p2) == "Mensagem #2"
        assert bob.decrypt(p1) == "Mensagem #1"
    _ok("Entrega fora de ordem dentro da janela de 64 (chegou #2 antes de #1): ambas ACEITAS.")

    _ataque("Reenviando o pacote #1 já recebido (Replay Attack clássico)...")
    with pytest.raises(ReplayError):
        with _silenciar_auditor():
            bob.decrypt(p1)
    _bloqueado("ReplayError: seq=1 já marcada como recebida na janela deslizante!")

    _ataque("Refletindo o pacote #1 de volta para a própria Alice (Reflection Attack)...")
    with pytest.raises(ValueError, match="HMAC"):
        with _silenciar_auditor():
            alice.decrypt(p1)
    _bloqueado("Reflexão bloqueada já no HMAC pelas chaves direcionais (além da verificação de sid)!")

    _ataque(f"Enviando {REPLAY_WINDOW_SIZE + 2} mensagens e tentando reinjetar uma mensagem antiga fora da janela...")
    with _silenciar_auditor():
        rajada = [alice.encrypt(f"rajada {i}") for i in range(REPLAY_WINDOW_SIZE + 2)]
        assert bob.decrypt(rajada[-1]) == f"rajada {REPLAY_WINDOW_SIZE + 1}"
    with pytest.raises(ReplayError):
        with _silenciar_auditor():
            bob.decrypt(rajada[0])
    _bloqueado(f"ReplayError: sequência muito antiga fora da janela de {REPLAY_WINDOW_SIZE} posições foi rejeitada!")

    _ataque("Injetando pacote com timestamp 1 hora no futuro além da tolerância...")
    env_futuro = {
        "seq": 999,
        "ts": int(time.time()) + MAX_FUTURE_SKEW_SECONDS + 3600,
        "sid": SecureSession._sender_id(alice.get_public_key()),
        "text": "mensagem do futuro",
    }
    epoch = alice.key_rotations.rotate_keys(direction=alice._send_direction)
    epoch_header = ROTATION_PACKET_MAGIC + epoch.to_bytes(ROTATION_EPOCH_LENGTH, "big")
    protocol = alice.key_rotations.get_protocol(epoch, direction=alice._send_direction)
    pacote_futuro = epoch_header + protocol.encrypt_message(
        json.dumps(env_futuro, separators=(",", ":")),
        aad=epoch_header,
    )
    with pytest.raises(ReplayError):
        with _silenciar_auditor():
            bob.decrypt(pacote_futuro)
    _bloqueado("ReplayError: timestamp no futuro além da tolerância (300 s) foi rejeitado!")

    # -------------------------------------------------------------------------
    # Passo 3.4: CORS restrito
    # -------------------------------------------------------------------------
    _passo(
        "3.4",
        "CORS restrito às origens autorizadas da aplicação (P0)",
        "A API local não usa wildcard ('*') nem allow_credentials=True: apenas as origens exatas dos\n"
        "frontends locais recebem o cabeçalho Access-Control-Allow-Origin.",
    )

    client = TestClient(app)
    res_evil = client.get("/health", headers={"Origin": "http://evil.example"})
    res_ok = client.get("/health", headers={"Origin": "http://127.0.0.1:5173"})
    assert "access-control-allow-origin" not in res_evil.headers
    assert res_ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"
    _detalhe("Origin: http://evil.example", "Access-Control-Allow-Origin = AUSENTE (bloqueado)")
    _detalhe("Origin: http://127.0.0.1:5173", "Access-Control-Allow-Origin = http://127.0.0.1:5173 (permitido)")
    _ok("CORS restrito validado: sites maliciosos não recebem permissão de leitura cross-origin.")

    _fechamento_bloco(
        "BLOCO 3/4 CONCLUÍDO — INTEGRIDADE VALIDADA",
        [
            "Chaves independentes de cifra e MAC por direção (Alice→Bob ≠ Bob→Alice).",
            "1 bit alterado em Cabeçalho, IV ou Cifra é rejeitado pelo HMAC antes de tocar no Serpent.",
            "Anti-replay completo: janela de 64, bloqueio de duplicata, reflexão e timestamp futuro.",
            "CORS restrito bloqueando origens desconhecidas.",
        ],
    )


# =============================================================================
# BLOCO 4 — PILAR 3: AUTENTICIDADE
# =============================================================================
def test_demo_4_pilar_autenticidade(tmp_path, monkeypatch):
    _secao(
        "BLOCO 4/4 — PILAR DA AUTENTICIDADE",
        "Provar que apenas quem realmente é o contato pode negociar chaves e acessar a API (defesa contra MitM e invasores).",
        "Trabalho 2 (Autenticidade: ECDSA Obrigatório, TOFU, Safety Number Estável, Bearer Token 401/403)",
    )

    alice_priv, alice_pub_pem = _gerar_identidade(silencioso=True)
    bob_priv, bob_pub_pem = _gerar_identidade(silencioso=True)
    hacker_priv, hacker_pub_pem = _gerar_identidade(silencioso=True)

    # -------------------------------------------------------------------------
    # Passo 4.1: Handshake sem assinatura ECDSA é recusado
    # -------------------------------------------------------------------------
    _passo(
        "4.1",
        "Exigência obrigatória de assinatura ECDSA em todo handshake ECDH",
        "Um handshake ECDH sem assinatura digital não prova autoria. No Shed, tanto a chave pública de identidade\n"
        "quanto a assinatura ECDSA-SHA256 são obrigatórias — qualquer tentativa de downgrade é recusada.",
    )

    with _silenciar_auditor():
        alice_s = SecureSession(alice_pub_pem)
        bob_s = SecureSession(bob_pub_pem)
        alice_eph, alice_sig = alice_s.get_signed_public_key(alice_priv)

    _ataque("Atacante remove o campo 'signature' do envelope KEY_EXCHANGE_INIT enviado para Bob...")
    with pytest.raises(ValueError, match="Assinatura ECDSA ausente"):
        bob_s.establish_session(alice_eph, signature=None, peer_identity_public_key_pem=alice_pub_pem)
    assert not bob_s.is_established
    _bloqueado("Handshake sem assinatura ECDSA foi recusado! Sessão permaneceu fechada.")

    # -------------------------------------------------------------------------
    # Passo 4.2: MitM tentando trocar a chave efêmera ECDH
    # -------------------------------------------------------------------------
    _passo(
        "4.2",
        "Defesa contra Man-in-the-Middle (MitM) na troca de chaves efêmeras",
        "O atacante intercepta o KEY_EXCHANGE_INIT de Alice e substitui a chave efêmera ECDH pela dele,\n"
        "mantendo a assinatura de Alice (pois ele não possui a chave privada de identidade de Alice).",
    )

    with _silenciar_auditor():
        hacker_s = SecureSession(hacker_pub_pem)
        hacker_eph = hacker_s.get_public_key()
    _detalhe("Chave efêmera legítima (Alice)", SecurityAuditor.fingerprint(alice_eph))
    _detalhe("Chave efêmera falsa (Hacker)", SecurityAuditor.fingerprint(hacker_eph))
    _ataque("Hacker envia sua própria chave efêmera tentando se passar por Alice...")

    with pytest.raises(ValueError, match="Assinatura ECDSA inválida"):
        with _silenciar_auditor():
            bob_s.establish_session(
                hacker_eph,
                signature=alice_sig,
                peer_identity_public_key_pem=alice_pub_pem,
            )
    _bloqueado("ECDSA-SHA256 detectou a adulteração da chave efêmera e bloqueou o MitM imediatamente!")

    # -------------------------------------------------------------------------
    # Passo 4.3: MitM no 1º contato (Relé malicioso) -> Safety Number diverge
    # -------------------------------------------------------------------------
    _passo(
        "4.3",
        "Defesa contra Relé malicioso no 1º contato — Divergência do Safety Number",
        "Mesmo no pior cenário (o próprio Relé entregando a identidade do Hacker no 1º contato com Alice e Bob),\n"
        "o Safety Number é derivado das chaves de identidade permanentes de cada ponta — os números divergem!",
    )
    _diagrama(
        """
        [ALICE] ◄─── sessão 1 (Alice + Hacker) ───► [HACKER / RELÉ MALICIOSO] ◄─── sessão 2 (Hacker + Bob) ───► [BOB]
        """
    )

    alice_v, _, _, _ = _estabelecer_par_assinado((alice_priv, alice_pub_pem), (hacker_priv, hacker_pub_pem), silencioso=True)
    bob_v, _, _, _ = _estabelecer_par_assinado((bob_priv, bob_pub_pem), (hacker_priv, hacker_pub_pem), silencioso=True)
    sn_a_mitm = alice_v.get_safety_number()
    sn_b_mitm = bob_v.get_safety_number()
    assert sn_a_mitm != sn_b_mitm

    _detalhe("Safety Number na tela de Alice", sn_a_mitm)
    _detalhe("Safety Number na tela de Bob", f"{sn_b_mitm}  ← DIFERENTE!")
    _bloqueado("Ao conferirem fora de banda (ex.: telefone/presencial), Alice e Bob descobrem o MitM na hora!")

    # -------------------------------------------------------------------------
    # Passo 4.4: TOFU bloqueando troca futura de identidade
    # -------------------------------------------------------------------------
    _passo(
        "4.4",
        "TOFU (Trust On First Use) — Bloqueio automático de troca de identidade no futuro",
        "No primeiro contato legítimo, Bob fixa a chave pública de identidade de Alice no SQLite local.\n"
        "Se no futuro o Relé tentar trocar a chave de Alice pela do Hacker, o cliente bloqueia sem aceitar.",
    )

    with _silenciar_auditor():
        bob_db = LocalStorage(
            "bob_tofu",
            db_dir=tmp_path,
            local_storage_key=b"t" * 32,
        )
        assert bob_db.verify_or_pin_contact_identity("alice", alice_pub_pem.decode("utf-8")) is True

    _detalhe("Identidade fixada de Alice", SecurityAuditor.fingerprint(alice_pub_pem))
    _detalhe("Identidade falsa do Hacker", SecurityAuditor.fingerprint(hacker_pub_pem))
    _ataque("Relé comprometido envia a chave do Hacker dizendo ser a nova chave de 'alice'...")

    with pytest.raises(ValueError, match="ALERTA MITM \\(TOFU\\)"):
        with _silenciar_auditor():
            bob_db.verify_or_pin_contact_identity("alice", hacker_pub_pem.decode("utf-8"))
    assert bob_db.get_pinned_contact_identity("alice").strip() == alice_pub_pem.decode("utf-8").strip()
    _bloqueado("ALERTA MITM (TOFU): troca automática recusada e chave original preservada no banco!")

    # -------------------------------------------------------------------------
    # Passo 4.5: Safety Number estável entre sessões legítimas
    # -------------------------------------------------------------------------
    _passo(
        "4.5",
        "Estabilidade do Safety Number entre sessões legítimas (Forward Secrecy + Identidade)",
        "Quando Alice e Bob encerram a sessão e fazem um novo handshake efêmero, a chave de sessão MUDA\n"
        "(Forward Secrecy), mas o Safety Number permanece IGUAL porque deriva das identidades permanentes.",
    )

    s1_a, s1_b, _, _ = _estabelecer_par_assinado((alice_priv, alice_pub_pem), (bob_priv, bob_pub_pem), silencioso=True)
    s2_a, s2_b, _, _ = _estabelecer_par_assinado((alice_priv, alice_pub_pem), (bob_priv, bob_pub_pem), silencioso=True)
    assert s1_a.session_key != s2_a.session_key
    assert s1_a.get_safety_number() == s1_b.get_safety_number() == s2_a.get_safety_number() == s2_b.get_safety_number()

    _detalhe("Sessão 1 — Chave de sessão", SecurityAuditor.fingerprint(s1_a.session_key))
    _detalhe("Sessão 2 — Chave de sessão", f"{SecurityAuditor.fingerprint(s2_a.session_key)} (NOVA chave efêmera!)")
    _detalhe("Sessão 1 — Safety Number", s1_a.get_safety_number())
    _detalhe("Sessão 2 — Safety Number", f"{s2_a.get_safety_number()} (ESTÁVEL!)")
    _ok("Safety Number manteve-se idêntico entre sessões legítimas e só muda se a identidade mudar.")

    # -------------------------------------------------------------------------
    # Passo 4.6: Autenticação real na API local e /chat/audit-log (401 / 403)
    # -------------------------------------------------------------------------
    _passo(
        "4.6",
        "Autenticação real por Bearer token na API local e na rota de auditoria (P0)",
        "Na instância local de Alice, testamos cada rota sensível em 3 cenários:\n"
        "(1) requisição anônima (sem header Authorization) → 401;\n"
        "(2) requisição com token JWT pertencente a outro usuário ('bob') → 403;\n"
        "(3) requisição com o token local aleatório ativo de 'alice' → 200.",
    )

    alice_token = _make_jwt("alice")
    bob_token = _make_jwt("bob")
    monkeypatch.setattr(state, "username", "alice")
    monkeypatch.setattr(state, "relay_jwt_token", alice_token)
    monkeypatch.setattr(state, "local_api_token", "local-api-token-alice")

    client = TestClient(app)
    for rota in ["/friends", "/chat/history/bob", "/chat/audit-log"]:
        st_anon = client.get(rota).status_code
        st_bob = client.get(rota, headers={"Authorization": f"Bearer {bob_token}"}).status_code
        assert st_anon == 401
        assert st_bob == 403
        _detalhe(f"GET {rota}", f"Anônimo → HTTP {st_anon} | Token de 'bob' → HTTP {st_bob}")

    st_alice = client.get(
        "/chat/audit-log",
        headers={"Authorization": "Bearer local-api-token-alice"},
    ).status_code
    assert st_alice == 200
    _detalhe("GET /chat/audit-log", f"Token de 'alice' → HTTP {st_alice} (autorizado)")
    _ok("Controle de acesso real validado: 401 sem token, 403 para outro usuário e 200 para o dono.")

    _fechamento_bloco(
        "BLOCO 4/4 CONCLUÍDO — AUTENTICIDADE VALIDADA",
        [
            "Handshake sem assinatura ECDSA é sempre recusado.",
            "MitM trocando chave efêmera é barrado pela assinatura ECDSA-SHA256.",
            "MitM no 1º contato é detectado pela divergência do Safety Number.",
            "TOFU bloqueia automaticamente troca futura de chave de identidade.",
            "Safety Number é estável entre sessões legítimas (mesmo com Forward Secrecy).",
            "API local e auditoria exigem Bearer token vinculado ao usuário (401 / 403 / 200).",
        ],
    )

    print(
        f"{_BOLD}NOTAS COMPLEMENTARES PARA A APRESENTAÇÃO:{_RESET}\n"
        f"  • Não-repúdio (Opção B): declarado fora do escopo desta POC — HMAC usa chave compartilhada\n"
        f"    (autentica o canal entre Alice e Bob, mas não prova autoria para terceiros).\n"
        f"  • Controles do Servidor Relé (JWT obrigatório sem padrão, /audit-log 401, CORS e Rate Limit 429):\n"
        f"    rode 'pytest -v server/tests' logo após este bloco.\n"
    )
