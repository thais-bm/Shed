# client/backend/src/backend/storage.py
import hashlib
import hmac
import os
import sqlite3
import subprocess
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .audit import SecurityAuditor

MAX_PENDING_CIPHERTEXTS = 100
MAX_QUARANTINED_MESSAGES = 1000
MAX_HANDSHAKE_REPLAY_ENTRIES = 10000
HANDSHAKE_REPLAY_RETENTION_SECONDS = 600
HISTORY_CIPHERTEXT_MAGIC = b"SHM1"


class PendingCiphertextLimitError(ValueError):
    pass


class LocalStorage:
    # Caminhos de banco cujo schema já foi criado neste processo (evita CREATE TABLE a cada mensagem)
    _initialized_paths: set[str] = set()
    _secured_directories: set[str] = set()
    _secured_files: set[str] = set()

    def __init__(
        self,
        owner_username: str,
        db_dir: str | Path = "data",
        local_storage_key: bytes | None = None,
    ):
        """
        Cada usuário rodando o cliente local terá seu próprio banco de dados.
        Ex: data/alice_history.db
        """
        self.owner = owner_username.strip().lower()
        self.local_storage_key = local_storage_key

        # Cria a pasta 'data' na raiz do backend, se não existir
        db_dir_path = Path(db_dir)
        db_dir_path.mkdir(parents=True, exist_ok=True)
        self._secure_directory(db_dir_path)

        self.db_path = db_dir_path / f"{self.owner}_history.db"

        path_key = str(self.db_path.resolve())
        if path_key not in LocalStorage._initialized_paths or not self.db_path.exists():
            self._init_db()
            LocalStorage._initialized_paths.add(path_key)
        self._secure_file(self.db_path)

    @classmethod
    def _secure_directory(cls, directory: Path) -> None:
        path_key = str(directory.resolve())
        if path_key in cls._secured_directories:
            return
        if os.name == "nt":
            principal = cls._current_principal()
            cls._run_icacls(
                directory,
                "/inheritance:r",
                "/grant:r",
                f"{principal}:(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            )
        else:
            os.chmod(directory, 0o700)
        cls._secured_directories.add(path_key)

    @classmethod
    def _secure_file(cls, file_path: Path) -> None:
        path_key = str(file_path.resolve())
        if path_key in cls._secured_files:
            return
        if os.name == "nt":
            cls._run_icacls(
                file_path,
                "/inheritance:r",
                "/grant:r",
                f"{cls._current_principal()}:(F)",
                "*S-1-5-18:(F)",
                "*S-1-5-32-544:(F)",
            )
        else:
            os.chmod(file_path, 0o600)
        cls._secured_files.add(path_key)

    @staticmethod
    def _current_principal() -> str:
        principal = subprocess.run(
            ["whoami"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if not principal:
            raise RuntimeError("Não foi possível determinar o usuário do sistema para proteger o cofre.")
        return principal

    @staticmethod
    def _run_icacls(path: Path, *arguments: str) -> None:
        result = subprocess.run(
            ["icacls", str(path), *arguments],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode:
            detail = (result.stderr or "").strip() or (result.stdout or "").strip()
            if not detail:
                detail = f"icacls encerrou com código {result.returncode}"
            raise OSError(f"Não foi possível restringir as permissões de {path}: {detail}")

    def _init_db(self):
        """Cria as tabelas caso seja a primeira vez abrindo o aplicativo."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    contact_username TEXT NOT NULL,
                    is_sender BOOLEAN NOT NULL,
                    content TEXT NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            # Guarda a Chave de Identidade local (a chave privada fica cifrada com local_storage_key)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS local_identity (
                    username TEXT PRIMARY KEY,
                    encrypted_private_key_pem BLOB NOT NULL,
                    public_key_pem TEXT NOT NULL,
                    kdf_salt BLOB,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            identity_columns = {
                row[1] for row in cursor.execute("PRAGMA table_info(local_identity)").fetchall()
            }
            if "kdf_salt" not in identity_columns:
                cursor.execute("ALTER TABLE local_identity ADD COLUMN kdf_salt BLOB")
            # TOFU (Trust On First Use): fixa a chave de identidade pública de cada contato
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS trusted_identities (
                    contact_username TEXT PRIMARY KEY,
                    public_identity_key_pem TEXT NOT NULL,
                    verified_safety_number TEXT,
                    safety_number_mac BLOB,
                    first_seen DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            trust_columns = {
                row[1] for row in cursor.execute("PRAGMA table_info(trusted_identities)").fetchall()
            }
            if "verified_safety_number" not in trust_columns:
                cursor.execute(
                    "ALTER TABLE trusted_identities ADD COLUMN verified_safety_number TEXT"
                )
            if "safety_number_mac" not in trust_columns:
                cursor.execute(
                    "ALTER TABLE trusted_identities ADD COLUMN safety_number_mac BLOB"
                )
            if "identity_mac" not in trust_columns:
                cursor.execute(
                    "ALTER TABLE trusted_identities ADD COLUMN identity_mac BLOB"
                )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_incoming_ciphertexts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    relay_delivery_id INTEGER,
                    contact_username TEXT NOT NULL,
                    payload_hex TEXT NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            pending_columns = {
                row[1]
                for row in cursor.execute(
                    "PRAGMA table_info(pending_incoming_ciphertexts)"
                ).fetchall()
            }
            if "relay_delivery_id" not in pending_columns:
                cursor.execute(
                    "ALTER TABLE pending_incoming_ciphertexts ADD COLUMN relay_delivery_id INTEGER"
                )
            cursor.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS pending_relay_delivery_id
                ON pending_incoming_ciphertexts (relay_delivery_id)
                WHERE relay_delivery_id IS NOT NULL
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantined_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    relay_delivery_id INTEGER UNIQUE,
                    contact_username TEXT NOT NULL,
                    envelope_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS accepted_handshake_inits (
                    contact_username TEXT NOT NULL,
                    nonce_hash TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    record_mac BLOB NOT NULL,
                    PRIMARY KEY (contact_username, nonce_hash)
                )
                """
            )
            has_persisted_sessions = cursor.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'established_sessions'"
            ).fetchone() is not None
            cursor.execute("DROP TABLE IF EXISTS established_sessions")
            conn.commit()
        if has_persisted_sessions:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("VACUUM")
        SecurityAuditor.log_step("STORAGE", "Banco de dados local inicializado.", f"Arquivo: {self.db_path}")

    # -------------------------------------------------------------------------
    # Identidade Local (Cifrada com a metade local do Split-Key)
    # -------------------------------------------------------------------------
    def save_my_identity(
        self,
        encrypted_private_key_pem: bytes,
        public_key_pem: str,
        kdf_salt: bytes | None = None,
    ) -> None:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                '''
                INSERT OR REPLACE INTO local_identity (username, encrypted_private_key_pem, public_key_pem, kdf_salt)
                VALUES (?, ?, ?, ?)
                ''',
                (self.owner, encrypted_private_key_pem, public_key_pem, kdf_salt),
            )
            conn.commit()
        SecurityAuditor.log_step(
            "STORAGE",
            "Chave de Identidade local salva no cofre SQLite.",
            "Chave privada protegida por local_storage_key (derivada via Argon2id com sal aleatório).",
        )

    def get_my_identity(self) -> dict | None:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                '''
                SELECT encrypted_private_key_pem, public_key_pem, kdf_salt
                FROM local_identity
                WHERE username = ?
                ''',
                (self.owner,),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    # -------------------------------------------------------------------------
    # TOFU (Trust On First Use) para Chaves de Identidade dos Contatos
    # -------------------------------------------------------------------------
    def verify_or_pin_contact_identity(
        self,
        contact_username: str,
        public_identity_key_pem: str,
        local_storage_key: bytes | None = None,
    ) -> bool:
        """
        Verifica se a chave de identidade do contato bate com a chave fixada no primeiro contato (TOFU).
        Se for o primeiro contato, fixa (salva) a chave. Se divergir, bloqueia por suspeita de MitM!
        """
        contact = contact_username.strip().lower()
        normalized_pem = public_identity_key_pem.strip()
        key = self._require_local_storage_key(local_storage_key)
        identity_mac = self._identity_mac(contact, normalized_pem, key)

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT public_identity_key_pem, identity_mac FROM trusted_identities "
                "WHERE contact_username = ?",
                (contact,),
            )
            row = cursor.fetchone()

            if row is None:
                cursor.execute(
                    """
                    INSERT INTO trusted_identities
                        (contact_username, public_identity_key_pem, identity_mac)
                    VALUES (?, ?, ?)
                    """,
                    (contact, normalized_pem, identity_mac),
                )
                conn.commit()
                SecurityAuditor.log_step(
                    "TOFU",
                    f"Primeiro contato com '{contact}': Chave de Identidade FIXADA no banco local.",
                    f"Fingerprint fixado: {SecurityAuditor.fingerprint(normalized_pem + chr(10))} (qualquer mudança futura será bloqueada)",
                )
                return True

            saved_pem = row["public_identity_key_pem"].strip()
            saved_mac = row["identity_mac"]
            if not isinstance(saved_mac, bytes) or not hmac.compare_digest(
                saved_mac,
                self._identity_mac(contact, saved_pem, key),
            ):
                raise ValueError(
                    "O registro local TOFU está sem autenticação válida. "
                    "Compare o fingerprint atual fora de banda e confirme a re-confiança."
                )

            if saved_pem != normalized_pem:
                SecurityAuditor.log_step(
                    "TOFU",
                    f"ALERTA MITM: Chave de Identidade de '{contact}' divergiu da chave salva!",
                )
                raise ValueError(
                    f"ALERTA MITM (TOFU): A Chave de Identidade de '{contact}' mudou! Conexão bloqueada."
                )

            SecurityAuditor.log_step(
                "TOFU",
                f"Chave de Identidade de '{contact}' confere com a fixada no primeiro contato.",
                f"Fingerprint: {SecurityAuditor.fingerprint(normalized_pem + chr(10))}",
            )
            return True

    def get_pinned_contact_identity(
        self,
        contact_username: str,
        local_storage_key: bytes | None = None,
    ) -> str | None:
        contact = contact_username.strip().lower()
        key = self._require_local_storage_key(local_storage_key)
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT public_identity_key_pem, identity_mac FROM trusted_identities "
                "WHERE contact_username = ?",
                (contact,),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        saved_pem, saved_mac = row
        normalized_pem = saved_pem.strip()
        if not isinstance(saved_mac, bytes) or not hmac.compare_digest(
            saved_mac,
            self._identity_mac(contact, normalized_pem, key),
        ):
            raise ValueError(
                "O registro local TOFU está sem autenticação válida. "
                "Compare o fingerprint atual fora de banda e confirme a re-confiança."
            )
        return normalized_pem

    def replace_pinned_contact_identity(
        self,
        contact_username: str,
        public_identity_key_pem: str,
        local_storage_key: bytes | None = None,
    ) -> None:
        contact = contact_username.strip().lower()
        normalized_pem = public_identity_key_pem.strip()
        key = self._require_local_storage_key(local_storage_key)
        identity_mac = self._identity_mac(contact, normalized_pem, key)
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                """
                UPDATE trusted_identities
                SET public_identity_key_pem = ?,
                    identity_mac = ?,
                    verified_safety_number = NULL,
                    safety_number_mac = NULL
                WHERE contact_username = ?
                """,
                (normalized_pem, identity_mac, contact),
            )
            if cursor.rowcount != 1:
                raise ValueError("A identidade do contato ainda não foi fixada localmente.")

    def _require_local_storage_key(self, key: bytes | None) -> bytes:
        effective_key = key if key is not None else self.local_storage_key
        if not isinstance(effective_key, bytes) or len(effective_key) != 32:
            raise ValueError("A chave local de armazenamento não está disponível.")
        return effective_key

    def _identity_mac(
        self,
        contact_username: str,
        public_identity_key_pem: str,
        local_storage_key: bytes,
    ) -> bytes:
        message = "\0".join(
            ("shed-tofu-pin-v1", self.owner, contact_username, public_identity_key_pem)
        ).encode("utf-8")
        return hmac.new(local_storage_key, message, hashlib.sha256).digest()

    def record_incoming_handshake_nonce(
        self,
        contact_username: str,
        nonce: bytes,
        timestamp: int,
        local_storage_key: bytes | None = None,
    ) -> bool:
        contact = contact_username.strip().lower()
        key = self._require_local_storage_key(local_storage_key)
        nonce_hash = hashlib.sha256(nonce).hexdigest()
        record_mac = self._handshake_nonce_mac(contact, nonce_hash, timestamp, key)
        cutoff = int(time.time()) - HANDSHAKE_REPLAY_RETENTION_SECONDS
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "DELETE FROM accepted_handshake_inits WHERE timestamp < ?",
                (cutoff,),
            )
            row = conn.execute(
                """
                SELECT timestamp, record_mac FROM accepted_handshake_inits
                WHERE contact_username = ? AND nonce_hash = ?
                """,
                (contact, nonce_hash),
            ).fetchone()
            if row:
                saved_timestamp, saved_mac = row
                expected_mac = self._handshake_nonce_mac(
                    contact,
                    nonce_hash,
                    saved_timestamp,
                    key,
                )
                if not isinstance(saved_mac, bytes) or not hmac.compare_digest(
                    saved_mac,
                    expected_mac,
                ):
                    raise ValueError("O registro local anti-replay do handshake foi alterado.")
                return False

            count = conn.execute(
                "SELECT COUNT(*) FROM accepted_handshake_inits"
            ).fetchone()[0]
            if count >= MAX_HANDSHAKE_REPLAY_ENTRIES:
                raise ValueError("O limite local de nonces recentes de handshake foi atingido.")
            conn.execute(
                """
                INSERT INTO accepted_handshake_inits
                    (contact_username, nonce_hash, timestamp, record_mac)
                VALUES (?, ?, ?, ?)
                """,
                (contact, nonce_hash, timestamp, record_mac),
            )
        return True

    def _handshake_nonce_mac(
        self,
        contact_username: str,
        nonce_hash: str,
        timestamp: int,
        local_storage_key: bytes,
    ) -> bytes:
        message = "\0".join(
            (
                "shed-handshake-replay-v1",
                self.owner,
                contact_username,
                nonce_hash,
                str(timestamp),
            )
        ).encode("utf-8")
        return hmac.new(local_storage_key, message, hashlib.sha256).digest()

    def get_safety_number_verification(
        self,
        contact_username: str,
        current_safety_number: str,
        local_storage_key: bytes,
    ) -> tuple[bool, bool]:
        contact = contact_username.strip().lower()
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                """
                SELECT verified_safety_number, safety_number_mac
                FROM trusted_identities
                WHERE contact_username = ?
                """,
                (contact,),
            ).fetchone()

        if row is None:
            return False, False
        saved_number = row["verified_safety_number"]
        saved_mac = row["safety_number_mac"]
        if saved_number is None and saved_mac is None:
            return False, False
        if not isinstance(saved_number, str) or not isinstance(saved_mac, bytes):
            raise ValueError("O registro local de verificação de segurança está inválido.")

        expected_mac = self._safety_number_mac(contact, saved_number, local_storage_key)
        if not hmac.compare_digest(saved_mac, expected_mac):
            raise ValueError("O registro local de verificação de segurança foi alterado.")
        return hmac.compare_digest(saved_number, current_safety_number), True

    def record_safety_number_verification(
        self,
        contact_username: str,
        safety_number: str,
        local_storage_key: bytes,
    ) -> None:
        contact = contact_username.strip().lower()
        mac = self._safety_number_mac(contact, safety_number, local_storage_key)
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                """
                UPDATE trusted_identities
                SET verified_safety_number = ?, safety_number_mac = ?
                WHERE contact_username = ?
                """,
                (safety_number, mac, contact),
            )
            if cursor.rowcount != 1:
                raise ValueError("A identidade do contato ainda não foi fixada localmente.")

    def _safety_number_mac(
        self,
        contact_username: str,
        safety_number: str,
        local_storage_key: bytes,
    ) -> bytes:
        if not isinstance(local_storage_key, bytes) or len(local_storage_key) != 32:
            raise ValueError("A chave local de armazenamento não está disponível.")
        message = "\0".join((self.owner, contact_username, safety_number)).encode("utf-8")
        return hmac.new(local_storage_key, message, hashlib.sha256).digest()

    def save_pending_ciphertext(
        self,
        contact_username: str,
        payload_hex: str,
        relay_delivery_id: int | None = None,
    ) -> int:
        contact = contact_username.strip().lower()
        if not payload_hex or len(payload_hex) > 65536:
            raise ValueError("Payload cifrado pendente inválido ou grande demais.")
        try:
            bytes.fromhex(payload_hex)
        except ValueError as exc:
            raise ValueError("Payload cifrado pendente não está em hexadecimal válido.") from exc

        with sqlite3.connect(self.db_path) as conn:
            if relay_delivery_id is not None:
                existing = conn.execute(
                    """
                    SELECT id, contact_username, payload_hex
                    FROM pending_incoming_ciphertexts
                    WHERE relay_delivery_id = ?
                    """,
                    (relay_delivery_id,),
                ).fetchone()
                if existing:
                    if existing[1] != contact or existing[2] != payload_hex:
                        raise ValueError("ID de entrega offline reutilizado com conteúdo diferente.")
                    return existing[0]
            count = conn.execute(
                "SELECT COUNT(*) FROM pending_incoming_ciphertexts"
            ).fetchone()[0]
            if count >= MAX_PENDING_CIPHERTEXTS:
                raise PendingCiphertextLimitError(
                    "Limite local de mensagens cifradas pendentes atingido."
                )
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO pending_incoming_ciphertexts
                    (relay_delivery_id, contact_username, payload_hex)
                VALUES (?, ?, ?)
                """,
                (relay_delivery_id, contact, payload_hex),
            )
            if relay_delivery_id is not None:
                row = conn.execute(
                    """
                    SELECT id FROM pending_incoming_ciphertexts
                    WHERE relay_delivery_id = ?
                    """,
                    (relay_delivery_id,),
                ).fetchone()
                if row:
                    return row[0]
            return cursor.lastrowid

    def get_pending_ciphertexts(self, contact_username: str) -> list[dict]:
        contact = contact_username.strip().lower()
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT id, relay_delivery_id, payload_hex
                FROM pending_incoming_ciphertexts
                WHERE contact_username = ?
                ORDER BY id ASC
                """,
                (contact,),
            ).fetchall()
            return [dict(row) for row in rows]

    def delete_pending_ciphertext(self, message_id: int) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "DELETE FROM pending_incoming_ciphertexts WHERE id = ?",
                (message_id,),
            )

    def quarantine_message(
        self,
        contact_username: str,
        envelope_type: str,
        reason: str,
        relay_delivery_id: int | None = None,
    ) -> None:
        contact = contact_username.strip().lower() or "<unknown>"
        safe_reason = reason[:500]
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO quarantined_messages
                    (relay_delivery_id, contact_username, envelope_type, reason)
                VALUES (?, ?, ?, ?)
                """,
                (relay_delivery_id, contact, envelope_type[:64], safe_reason),
            )
            conn.execute(
                """
                DELETE FROM quarantined_messages
                WHERE id NOT IN (
                    SELECT id FROM quarantined_messages
                    ORDER BY id DESC LIMIT ?
                )
                """,
                (MAX_QUARANTINED_MESSAGES,),
            )

    # -------------------------------------------------------------------------
    # Histórico de Mensagens
    # -------------------------------------------------------------------------
    def save_message(self, contact_username: str, is_sender: bool, content: str):
        """
        Salva a mensagem cifrada e autenticada no histórico local.
        is_sender = True (Mensagem que eu enviei)
        is_sender = False (Mensagem que eu recebi)
        """
        contact = contact_username.strip().lower()
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                """
                INSERT INTO messages (contact_username, is_sender, content)
                VALUES (?, ?, ?)
                """,
                (contact, is_sender, b""),
            )
            message_id = cursor.lastrowid
            ciphertext = self._encrypt_history_content(
                content,
                self._history_aad(message_id, contact, is_sender),
            )
            conn.execute(
                "UPDATE messages SET content = ? WHERE id = ?",
                (ciphertext, message_id),
            )

        direcao = "Enviada para" if is_sender else "Recebida de"
        SecurityAuditor.log_step("STORAGE", f"Mensagem registrada no histórico.", f"{direcao} {contact_username}")

    def encrypt_legacy_history(self) -> None:
        """Encrypts existing plaintext rows after the local vault is unlocked."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, contact_username, is_sender, content FROM messages"
            ).fetchall()
            for row in rows:
                stored_content = row["content"]
                if isinstance(stored_content, bytes) and stored_content.startswith(
                    HISTORY_CIPHERTEXT_MAGIC
                ):
                    continue
                if isinstance(stored_content, str):
                    plaintext = stored_content
                elif isinstance(stored_content, bytes):
                    try:
                        plaintext = stored_content.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise ValueError("Histórico legado local inválido.") from exc
                else:
                    raise ValueError("Formato de histórico local desconhecido.")

                ciphertext = self._encrypt_history_content(
                    plaintext,
                    self._history_aad(
                        row["id"],
                        row["contact_username"],
                        bool(row["is_sender"]),
                    ),
                )
                conn.execute(
                    "UPDATE messages SET content = ? WHERE id = ?",
                    (ciphertext, row["id"]),
                )

    def get_chat_history(self, contact_username: str) -> list[dict]:
        """
        Retorna toda a conversa com um contato específico, formatada
        como uma lista de dicionários para a API devolver ao React.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                '''
                SELECT id, is_sender, content, timestamp
                FROM messages 
                WHERE contact_username = ? 
                ORDER BY timestamp ASC, id ASC
                ''',
                (contact_username.strip().lower(),)
            )
            rows = cursor.fetchall()

        history = []
        for row in rows:
            item = dict(row)
            item["content"] = self._decrypt_history_content(
                item["content"],
                self._history_aad(
                    item["id"],
                    contact_username.strip().lower(),
                    bool(item["is_sender"]),
                ),
            )
            del item["id"]
            history.append(item)
        return history

    def _history_aad(self, message_id: int, contact: str, is_sender: bool) -> bytes:
        return f"{self.owner}\0{contact}\0{int(is_sender)}\0{message_id}".encode("utf-8")

    def _history_cipher(self) -> AESGCM:
        if not isinstance(self.local_storage_key, bytes) or len(self.local_storage_key) != 32:
            raise RuntimeError("Desbloqueie o cofre local para acessar o histórico.")
        history_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"shed-local-history-v1",
        ).derive(self.local_storage_key)
        return AESGCM(history_key)

    def _encrypt_history_content(self, plaintext: str, aad: bytes) -> bytes:
        nonce = os.urandom(12)
        return HISTORY_CIPHERTEXT_MAGIC + nonce + self._history_cipher().encrypt(
            nonce,
            plaintext.encode("utf-8"),
            aad,
        )

    def _decrypt_history_content(self, stored_content: bytes | str, aad: bytes) -> str:
        if not isinstance(stored_content, bytes) or not stored_content.startswith(
            HISTORY_CIPHERTEXT_MAGIC
        ):
            raise ValueError("Histórico local ainda não foi migrado para formato cifrado.")
        nonce_start = len(HISTORY_CIPHERTEXT_MAGIC)
        nonce_end = nonce_start + 12
        if len(stored_content) < nonce_end + 16:
            raise ValueError("Registro de histórico local truncado.")
        try:
            plaintext = self._history_cipher().decrypt(
                stored_content[nonce_start:nonce_end],
                stored_content[nonce_end:],
                aad,
            )
            return plaintext.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError) as exc:
            raise ValueError("A autenticação do histórico local falhou.") from exc