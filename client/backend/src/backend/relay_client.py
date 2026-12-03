# client/backend/src/backend/relay_client.py
import asyncio
import hashlib
import json
import os
import time
import httpx
import websockets
from fastapi import HTTPException

from .audit import SecurityAuditor
from .limits import MAX_WEBSOCKET_FRAME_BYTES
from .session import SecureSession
from .state import RELAY_HTTP_BASE_URL, RELAY_WS_BASE_URL, state
from .storage import LocalStorage, PendingCiphertextLimitError

MAX_HANDSHAKE_AGE_SECONDS = 300
MAX_HANDSHAKE_FUTURE_SKEW_SECONDS = 300


# =============================================================================
# Comunicação HTTP com o Relé
# =============================================================================
async def relay_request(
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict | None = None,
    json_body: dict | None = None,
) -> dict:
    """
    Faz uma requisição HTTP ao Servidor Relé e converte erros em HTTPException,
    repassando a mensagem de erro original do relé para o cliente.
    """
    async with httpx.AsyncClient(timeout=10.0) as client:
        res = await client.request(
            method,
            f"{RELAY_HTTP_BASE_URL}{path}",
            headers=headers,
            params=params,
            json=json_body,
        )

    if not res.is_success:
        try:
            detail = res.json().get("detail", res.text)
        except ValueError:
            detail = res.text
        raise HTTPException(
            status_code=res.status_code,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"} if res.status_code == 401 else None,
        )
    return res.json()


async def fetch_and_pin_peer_identity_key(peer_username: str) -> bytes | None:
    """
    Busca a Chave Pública de Identidade do contato no Servidor Relé
    e aplica a política TOFU (Trust On First Use) no banco SQLite local.
    """
    if not state.username:
        return None

    if state.local_storage_key is None:
        raise RuntimeError("O cofre local precisa estar desbloqueado para validar a identidade.")
    db = LocalStorage(
        state.username,
        local_storage_key=state.local_storage_key,
    )
    pinned = db.get_pinned_contact_identity(peer_username)

    if state.relay_jwt_token:
        try:
            data = await relay_request(
                "GET",
                f"/users/{peer_username}/identity-key",
                headers={"Authorization": f"Bearer {state.relay_jwt_token}"},
            )
            pub_pem = data.get("public_identity_key")
            if pub_pem:
                # Dispara ValueError se a chave divergir da fixada (possível MitM)
                db.verify_or_pin_contact_identity(peer_username, pub_pem)
                return pub_pem.encode("utf-8")
        except HTTPException as exc:
            SecurityAuditor.log_step("API", f"Aviso ao consultar identidade de {peer_username}: {exc.detail}")

    return pinned.encode("utf-8") if pinned else None


# =============================================================================
# Construção de Envelopes do Handshake
# =============================================================================
def _canonical_handshake_fields(envelope: dict) -> bytes:
    keys = ["type", "from", "to", "public_key", "nonce", "timestamp"]
    if envelope.get("type") == "KEY_EXCHANGE_REPLY":
        keys.append("initiator_nonce")
    fields = {key: envelope[key] for key in keys}
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _canonical_envelope(envelope: dict) -> bytes:
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _handshake_transcript_hash(
    init_envelope: dict,
    reply_envelope: dict,
    init_identity_key_pem: bytes,
    reply_identity_key_pem: bytes,
) -> bytes:
    transcript = b"\0".join(
        (
            _canonical_envelope(init_envelope),
            _canonical_envelope(reply_envelope),
            init_identity_key_pem.strip(),
            reply_identity_key_pem.strip(),
        )
    )
    return hashlib.sha256(transcript).digest()


def _validate_handshake_envelope(
    envelope: dict,
    expected_type: str,
    sender: str,
    recipient: str,
) -> tuple[bytes, bytes, bytes]:
    if not isinstance(envelope, dict) or envelope.get("type") != expected_type:
        raise ValueError("Tipo de envelope de handshake inválido.")
    if (
        not isinstance(envelope.get("from"), str)
        or envelope["from"].strip().lower() != sender.strip().lower()
        or not isinstance(envelope.get("to"), str)
        or envelope["to"].strip().lower() != recipient.strip().lower()
    ):
        raise ValueError("Participantes do handshake não correspondem ao envelope.")

    public_key = envelope.get("public_key")
    nonce_hex = envelope.get("nonce")
    timestamp = envelope.get("timestamp")
    signature_hex = envelope.get("signature")
    if not isinstance(signature_hex, str) or not signature_hex.strip():
        raise ValueError("Assinatura ECDSA ausente no handshake autenticado.")
    if (
        not isinstance(public_key, str)
        or not public_key
        or len(public_key) > 4096
        or not isinstance(nonce_hex, str)
        or len(nonce_hex) != 64
        or not isinstance(timestamp, int)
        or isinstance(timestamp, bool)
        or len(signature_hex) > 2048
    ):
        raise ValueError("Campos do handshake ausentes ou malformados.")
    try:
        nonce = bytes.fromhex(nonce_hex)
        signature = bytes.fromhex(signature_hex)
    except ValueError as exc:
        raise ValueError("Nonce ou assinatura do handshake malformados.") from exc
    if len(nonce) != 32 or not signature:
        raise ValueError("Nonce ou assinatura do handshake inválidos.")

    now = int(time.time())
    if timestamp < now - MAX_HANDSHAKE_AGE_SECONDS:
        raise ValueError("Handshake expirado; inicie uma nova troca de chaves.")
    if timestamp > now + MAX_HANDSHAKE_FUTURE_SKEW_SECONDS:
        raise ValueError("Timestamp do handshake está muito adiantado.")

    if expected_type == "KEY_EXCHANGE_REPLY":
        initiator_nonce = envelope.get("initiator_nonce")
        if not isinstance(initiator_nonce, str) or len(initiator_nonce) != 64:
            raise ValueError("O reply não ecoa um nonce de INIT válido.")
        try:
            if len(bytes.fromhex(initiator_nonce)) != 32:
                raise ValueError("Nonce do INIT no reply inválido.")
        except ValueError as exc:
            raise ValueError("Nonce do INIT no reply inválido.") from exc

    return signature, _canonical_handshake_fields(envelope), nonce


def _build_key_exchange_envelope(tipo: str, contato: str, sessao: SecureSession) -> dict[str, str | int]:
    """Cria um handshake assinado que vincula participantes, frescor e chaves efêmeras."""
    if not state.username or state.identity_private_key is None:
        raise RuntimeError(
            "Chave privada de identidade ausente: não é possível assinar o handshake ECDH."
        )
    fields: dict[str, str | int] = {
        "type": tipo,
        "from": state.username,
        "to": contato,
        "public_key": sessao.get_public_key().decode("utf-8"),
        "nonce": os.urandom(32).hex(),
        "timestamp": int(time.time()),
    }
    if tipo == "KEY_EXCHANGE_REPLY":
        init_envelope = sessao.handshake_init_envelope
        if not init_envelope:
            raise RuntimeError("Não há INIT para vincular ao reply do handshake.")
        fields["initiator_nonce"] = init_envelope["nonce"]
    signature = sessao.identity_manager.sign_handshake_payload(
        state.identity_private_key,
        _canonical_handshake_fields(fields),
    )
    envelope = {**fields, "signature": signature.hex()}
    if tipo == "KEY_EXCHANGE_INIT":
        sessao.handshake_role = "initiator"
        sessao.handshake_init_envelope = envelope
    elif tipo == "KEY_EXCHANGE_REPLY":
        sessao.handshake_role = "responder"
        sessao.handshake_reply_envelope = envelope
    else:
        raise ValueError("Tipo de handshake não suportado.")
    return envelope


def _new_secure_session() -> SecureSession:
    identity_key = state.identity_public_key_pem
    return SecureSession(
        my_identity_public_key_pem=identity_key.encode("utf-8") if identity_key else None
    )


async def _send_key_confirmation(
    ws,
    session: SecureSession,
    sender: str,
    recipient: str,
    role: str,
) -> None:
    if session.transcript_hash is None:
        raise RuntimeError("Não há transcript de handshake para confirmar.")
    confirmation = {
        "type": "KEY_EXCHANGE_CONFIRM",
        "from": sender,
        "to": recipient,
        "role": role,
        "transcript_hash": session.transcript_hash.hex(),
        "confirmation": session.key_confirmation(role, sender, recipient),
    }
    await ws.send(json.dumps(confirmation))


async def _establish_from_envelope(
    sessao: SecureSession,
    remetente: str,
    envelope: dict,
    signature: bytes,
    peer_identity_key_pem: bytes,
    transcript_hash: bytes,
    signed_payload: bytes,
) -> None:
    """Valida assinatura/TOFU e deriva uma chave vinculada ao transcript completo."""
    sessao.establish_session(
        peer_public_key_pem=envelope["public_key"].encode("utf-8"),
        signature=signature,
        peer_identity_public_key_pem=peer_identity_key_pem,
        transcript_hash=transcript_hash,
        signed_payload=signed_payload,
        require_key_confirmation=True,
    )
    safety_number_detail = (
        f"Safety Number  : {sessao.get_safety_number()} (conferir fora de banda)\n"
        if sessao.my_identity_public_key_pem and sessao.peer_identity_public_key_pem
        else "Safety Number indisponível: as identidades permanentes não estão disponíveis.\n"
    )
    SecurityAuditor.log_step(
        "HANDSHAKE",
        f"Chave ECDH derivada para '{remetente}'; aguardando confirmação HMAC.",
        f"Chave de sessão: fingerprint {SecurityAuditor.fingerprint(sessao.session_key)} (deve ser igual nos dois lados)\n"
        f"{safety_number_detail}"
        "A chave de sessão permanece somente em memória; a chave privada ECDH efêmera foi descartada.",
    )


async def send_handshake_init(contato: str, current_user: str) -> SecureSession:
    """
    Garante que o KEY_EXCHANGE_INIT só é criado e enviado se ainda NÃO existir
    nenhuma sessão (estabelecida ou aguardando resposta) para este contato.
    """
    contato = contato.strip().lower()
    sessao_existente = state.active_sessions.get(contato)
    if sessao_existente is not None:
        init_envelope = sessao_existente.handshake_init_envelope
        timestamp = init_envelope.get("timestamp") if init_envelope else None
        now = int(time.time())
        if (
            sessao_existente.is_established
            or (
                isinstance(timestamp, int)
                and not isinstance(timestamp, bool)
                and now - MAX_HANDSHAKE_AGE_SECONDS
                <= timestamp
                <= now + MAX_HANDSHAKE_FUTURE_SKEW_SECONDS
            )
        ):
            return sessao_existente
        state.active_sessions.pop(contato, None)
        sessao_existente.close()

    if not state.relay_websocket:
        raise HTTPException(status_code=503, detail="Sem conexão com o relé.")

    SecurityAuditor.banner(
        f"CHAVES 3/4 - HANDSHAKE COM '{contato}' (iniciado por '{current_user}')",
        "ECDH autenticado por ECDSA: troca só de chaves PÚBLICAS, assinadas.",
    )
    sessao = _new_secure_session()
    state.active_sessions[contato] = sessao
    convite = _build_key_exchange_envelope("KEY_EXCHANGE_INIT", contato, sessao)
    await state.relay_websocket.send(json.dumps(convite))
    SecurityAuditor.log_step(
        "HANDSHAKE",
        f"KEY_EXCHANGE_INIT enviado para '{contato}' pelo Relé.",
        f"Chave efêmera ECDH enviada: fingerprint {SecurityAuditor.fingerprint(sessao.get_public_key())}\n"
        f"Assinada com ECDSA: {'sim' if 'signature' in convite else 'NÃO (sem identidade local)'}\n"
        "Aguardando KEY_EXCHANGE_REPLY e as confirmações HMAC nos dois sentidos.",
    )
    return sessao

def flush_pending_ciphertexts(contato: str) -> None:
    """Decifra mensagens cifradas persistidas enquanto o handshake estava pendente."""
    sessao = state.active_sessions.get(contato)
    if not sessao or not sessao.is_established or not state.username:
        return

    if state.local_storage_key is None:
        raise RuntimeError("O cofre local precisa estar desbloqueado para processar mensagens.")
    db = LocalStorage(state.username, local_storage_key=state.local_storage_key)
    pendentes_entrada = db.get_pending_ciphertexts(contato)
    for pending in pendentes_entrada:
        message_id = pending["id"]
        try:
            texto_limpo = sessao.decrypt(bytes.fromhex(pending["payload_hex"]))
        except ValueError as exc:
            db.quarantine_message(
                contato,
                "CHAT_MESSAGE",
                str(exc),
                relay_delivery_id=pending["relay_delivery_id"],
            )
            db.delete_pending_ciphertext(message_id)
            SecurityAuditor.log_step(
                "API",
                f"Mensagem cifrada pendente de '{contato}' movida para quarentena.",
                _escape_terminal_controls(str(exc)),
            )
            continue
        db.save_message(
            contact_username=contato,
            is_sender=False,
            content=texto_limpo,
        )
        db.delete_pending_ciphertext(message_id)
        SecurityAuditor.log_step(
            "API",
            f"Mensagem retida de '{contato}' decifrada e salva localmente.",
        )

# =============================================================================
# Handlers de Envelopes Recebidos do Relé
# =============================================================================
def _escape_terminal_controls(text: str) -> str:
    escaped = []
    for char in text:
        if char.isprintable():
            escaped.append(char)
        elif ord(char) <= 0xFF:
            escaped.append(f"\\x{ord(char):02x}")
        elif ord(char) <= 0xFFFF:
            escaped.append(f"\\u{ord(char):04x}")
        else:
            escaped.append(f"\\U{ord(char):08x}")
    return "".join(escaped)


async def _handle_error(ws, remetente: str, envelope: dict) -> None:
    reason = envelope.get("reason", "Erro desconhecido")
    if not isinstance(reason, str):
        reason = "<motivo omitido: valor não textual>"
    SecurityAuditor.log_step(
        "API",
        "Erro retornado pelo Servidor Relé:",
        _escape_terminal_controls(reason),
    )


async def _handle_offline_queued(ws, remetente: str, envelope: dict) -> None:
    SecurityAuditor.log_step(
        "API",
        f"Destinatário '{envelope.get('recipient', '?')}' está OFFLINE.",
        f"Pacote {envelope.get('envelope_type', 'PACKET')} guardado com segurança na fila Store-and-Forward do Relé!",
    )


async def _handle_key_exchange_init(ws, remetente: str, envelope: dict) -> None:
    sessao_atual = state.active_sessions.get(remetente)
    if not state.username or not state.local_storage_key:
        raise RuntimeError("O cofre local precisa estar desbloqueado para validar o handshake.")
    signature, signed_payload, nonce = _validate_handshake_envelope(
        envelope,
        "KEY_EXCHANGE_INIT",
        remetente,
        state.username,
    )
    if (
        sessao_atual
        and sessao_atual.handshake_role == "responder"
        and sessao_atual.handshake_init_envelope
        and _canonical_envelope(sessao_atual.handshake_init_envelope) == _canonical_envelope(envelope)
    ):
        reply = sessao_atual.handshake_reply_envelope
        if reply:
            await ws.send(json.dumps(reply))
        return

    SecurityAuditor.banner(
        f"CHAVES 3/4 - HANDSHAKE RECEBIDO DE '{remetente}'",
        "Validando assinatura, nonce, participantes e identidade antes de aceitar a chave efêmera.",
    )
    SecurityAuditor.log_step("HANDSHAKE", f"KEY_EXCHANGE_INIT recebido de '{remetente}'.")
    nova_sessao = _new_secure_session()
    nova_sessao.handshake_role = "responder"
    nova_sessao.handshake_init_envelope = dict(envelope)
    accepted = False
    try:
        peer_identity_key_pem = await fetch_and_pin_peer_identity_key(remetente)
        if not peer_identity_key_pem or not state.identity_public_key_pem:
            raise ValueError("Não foi possível obter ambas as identidades do handshake.")
        resposta = _build_key_exchange_envelope("KEY_EXCHANGE_REPLY", remetente, nova_sessao)
        transcript_hash = _handshake_transcript_hash(
            envelope,
            resposta,
            peer_identity_key_pem,
            state.identity_public_key_pem.encode("utf-8"),
        )
        await _establish_from_envelope(
            nova_sessao,
            remetente,
            envelope,
            signature,
            peer_identity_key_pem,
            transcript_hash,
            signed_payload,
        )
        recorded = LocalStorage(
            state.username,
            local_storage_key=state.local_storage_key,
        ).record_incoming_handshake_nonce(
            remetente,
            nonce,
            envelope["timestamp"],
        )
        if not recorded:
            raise ValueError("Nonce de INIT do handshake já foi utilizado.")

        # Em glare, o menor username mantém seu INIT original.
        if sessao_atual and not sessao_atual.is_established and state.username < remetente:
            SecurityAuditor.log_step(
                "API",
                f"Handshake simultâneo detectado com '{remetente}'. Mantendo nosso convite prioritário.",
            )
            return
        if sessao_atual:
            sessao_atual.close()
        state.active_sessions[remetente] = nova_sessao
        accepted = True
    finally:
        if not accepted:
            nova_sessao.close()

    await ws.send(json.dumps(resposta))

async def _handle_key_exchange_reply(ws, remetente: str, envelope: dict) -> None:
    sessao = state.active_sessions.get(remetente)
    if not sessao or sessao.handshake_role != "initiator":
        return

    signature, signed_payload, _ = _validate_handshake_envelope(
        envelope,
        "KEY_EXCHANGE_REPLY",
        remetente,
        state.username or "",
    )
    init_envelope = sessao.handshake_init_envelope
    if not init_envelope or envelope.get("initiator_nonce") != init_envelope.get("nonce"):
        raise ValueError("KEY_EXCHANGE_REPLY não corresponde ao INIT pendente.")
    if sessao.transcript_hash is not None:
        if (
            sessao.handshake_reply_envelope
            and _canonical_envelope(sessao.handshake_reply_envelope) == _canonical_envelope(envelope)
        ):
            await _send_key_confirmation(ws, sessao, state.username or "", remetente, "initiator")
            return
        raise ValueError("Foi recebido um reply diferente para a sessão já negociada.")

    SecurityAuditor.log_step("HANDSHAKE", f"KEY_EXCHANGE_REPLY recebido de '{remetente}'.")
    peer_identity_key_pem = await fetch_and_pin_peer_identity_key(remetente)
    if not peer_identity_key_pem or not state.identity_public_key_pem:
        raise ValueError("Não foi possível obter ambas as identidades do handshake.")
    transcript_hash = _handshake_transcript_hash(
        init_envelope,
        envelope,
        state.identity_public_key_pem.encode("utf-8"),
        peer_identity_key_pem,
    )
    try:
        await _establish_from_envelope(
            sessao,
            remetente,
            envelope,
            signature,
            peer_identity_key_pem,
            transcript_hash,
            signed_payload,
        )
        sessao.handshake_reply_envelope = dict(envelope)
        await _send_key_confirmation(ws, sessao, state.username or "", remetente, "initiator")
    except (HTTPException, RuntimeError, ValueError):
        state.active_sessions.pop(remetente, None)
        sessao.close()
        raise


async def _handle_key_exchange_confirm(ws, remetente: str, envelope: dict) -> None:
    sessao = state.active_sessions.get(remetente)
    if not sessao or not state.username:
        raise ValueError("Confirmação recebida sem handshake pendente.")
    if (
        envelope.get("type") != "KEY_EXCHANGE_CONFIRM"
        or envelope.get("from", "").strip().lower() != remetente.strip().lower()
        or envelope.get("to", "").strip().lower() != state.username.strip().lower()
        or envelope.get("transcript_hash") != (
            sessao.transcript_hash.hex() if sessao.transcript_hash else None
        )
    ):
        raise ValueError("Confirmação de chave não corresponde ao handshake.")

    peer_role = "initiator" if sessao.handshake_role == "responder" else "responder"
    if envelope.get("role") != peer_role or not sessao.verify_key_confirmation(
        peer_role,
        remetente,
        state.username,
        envelope.get("confirmation"),
    ):
        raise ValueError("Confirmação de chave inválida.")

    if peer_role == "initiator":
        await _send_key_confirmation(ws, sessao, state.username, remetente, "responder")
    sessao.mark_key_confirmed()
    flush_pending_ciphertexts(remetente)

async def _handle_chat_message(
    ws,
    remetente: str,
    envelope: dict,
    relay_delivery_id: int | None = None,
) -> None:
    sessao = state.active_sessions.get(remetente)
    if not sessao or not sessao.is_established:
        payload_hex = envelope.get("payload")
        if not isinstance(payload_hex, str):
            raise ValueError("Mensagem cifrada sem payload textual.")
        SecurityAuditor.log_step(
            "API",
            f"Mensagem cifrada de '{remetente}' recebida antes da conclusão do handshake. Persistida localmente.",
        )
        try:
            LocalStorage(
                state.username,
                local_storage_key=state.local_storage_key,
            ).save_pending_ciphertext(
                remetente,
                payload_hex,
                relay_delivery_id=relay_delivery_id,
            )
        except PendingCiphertextLimitError:
            raise
        except ValueError as exc:
            LocalStorage(state.username).quarantine_message(
                remetente,
                "CHAT_MESSAGE",
                str(exc),
                relay_delivery_id=relay_delivery_id,
            )
            SecurityAuditor.log_step(
                "API",
                f"Mensagem cifrada de '{remetente}' não pôde ser retida e foi movida para quarentena.",
                _escape_terminal_controls(str(exc)),
            )
        return

    try:
        texto_limpo = sessao.decrypt(bytes.fromhex(envelope["payload"]))
    except (KeyError, TypeError, ValueError) as exc:
        LocalStorage(state.username).quarantine_message(
            remetente,
            "CHAT_MESSAGE",
            str(exc),
        )
        SecurityAuditor.log_step(
            "API",
            f"REPLAY/mensagem inválida de '{remetente}' movida para quarentena.",
            _escape_terminal_controls(str(exc)),
        )
        return
    SecurityAuditor.log_step("API", f"Nova mensagem recebida de '{remetente}' e salva localmente.")
    if state.local_storage_key is None:
        raise RuntimeError("O cofre local precisa estar desbloqueado para salvar mensagens.")
    LocalStorage(
        state.username,
        local_storage_key=state.local_storage_key,
    ).save_message(contact_username=remetente, is_sender=False, content=texto_limpo)

_ENVELOPE_HANDLERS = {
    "ERROR": _handle_error,
    "OFFLINE_QUEUED": _handle_offline_queued,
    "KEY_EXCHANGE_INIT": _handle_key_exchange_init,
    "KEY_EXCHANGE_REPLY": _handle_key_exchange_reply,
    "KEY_EXCHANGE_CONFIRM": _handle_key_exchange_confirm,
    "CHAT_MESSAGE": _handle_chat_message,
}


async def _handle_offline_delivery(ws, delivery: dict) -> None:
    message_id = delivery.get("id")
    envelope = delivery.get("envelope")
    if (
        not isinstance(message_id, int)
        or isinstance(message_id, bool)
        or message_id <= 0
        or not isinstance(envelope, dict)
    ):
        raise ValueError("Entrega offline inválida.")

    if str(delivery.get("from", "")).strip().lower() != "relay":
        raise ValueError("Entrega offline recebida de uma origem inválida.")
    if (
        not state.username
        or not isinstance(envelope.get("to"), str)
        or envelope["to"].strip().lower() != state.username
    ):
        raise ValueError("Entrega offline endereçada a outro usuário.")

    tipo = envelope.get("type")
    raw_sender = envelope.get("from")
    remetente = raw_sender.strip().lower() if isinstance(raw_sender, str) else ""
    try:
        if tipo not in {
            "KEY_EXCHANGE_INIT",
            "KEY_EXCHANGE_REPLY",
            "KEY_EXCHANGE_CONFIRM",
            "CHAT_MESSAGE",
        }:
            raise ValueError(f"Tipo de envelope offline inválido: {tipo}")
        if not remetente:
            raise ValueError("Mensagem offline sem remetente válido.")
        handler = _ENVELOPE_HANDLERS.get(tipo)
        if handler is None:
            raise ValueError(f"Tipo de envelope offline sem handler: {tipo}")
        if tipo == "CHAT_MESSAGE":
            await handler(
                ws,
                remetente,
                envelope,
                relay_delivery_id=message_id,
            )
        else:
            await handler(ws, remetente, envelope)
    except PendingCiphertextLimitError:
        SecurityAuditor.log_step(
            "API",
            f"Entrega offline {message_id} adiada: fila local cheia; cópia mantida no relé.",
        )
        return
    except (KeyError, TypeError, ValueError) as exc:
        LocalStorage(state.username).quarantine_message(
            remetente,
            str(tipo),
            str(exc),
            relay_delivery_id=message_id,
        )
        SecurityAuditor.log_step(
            "API",
            f"Entrega offline inválida de '{remetente}' movida para quarentena; cópia do relé descartada.",
            _escape_terminal_controls(str(exc)),
        )

    await ws.send(
        json.dumps(
            {
                "type": "OFFLINE_ACK",
                "from": state.username,
                "id": message_id,
            }
        )
    )


# =============================================================================
# Ciclo de Vida da Conexão WebSocket
# =============================================================================
def get_relay_ws_url() -> str:
    if not state.username or not state.relay_jwt_token:
        raise RuntimeError("Usuário ainda não autenticado.")
    return f"{RELAY_WS_BASE_URL}/ws/{state.username}"


async def listen_to_relay() -> None:
    """
    Tarefa em background iniciada após o login/registro.
    Escuta o servidor relé e despacha cada envelope para o handler correspondente.
    """
    if not state.username or not state.relay_jwt_token:
        return

    try:
        ws_headers = {"Authorization": f"Bearer {state.relay_jwt_token}"}
        async with websockets.connect(
            get_relay_ws_url(),
            additional_headers=ws_headers,
            max_size=MAX_WEBSOCKET_FRAME_BYTES,
        ) as ws:
            state.relay_websocket = ws
            SecurityAuditor.log_step("API", f"Conectado ao Relé Central como '{state.username}'")

            async for raw_message in ws:
                try:
                    envelope = json.loads(raw_message)
                    tipo = envelope.get("type")
                    if tipo == "OFFLINE_DELIVERY":
                        await _handle_offline_delivery(ws, envelope)
                        continue

                    remetente = str(envelope.get("from", "")).strip().lower()
                    if tipo in {"ERROR", "OFFLINE_QUEUED"} and remetente != "relay":
                        SecurityAuditor.log_step(
                            "API",
                            f"Mensagem de controle '{tipo}' rejeitada: origem inválida.",
                        )
                        continue

                    handler = _ENVELOPE_HANDLERS.get(tipo)
                    if handler is None:
                        SecurityAuditor.log_step("API", f"Envelope de tipo desconhecido ignorado: {tipo}")
                        continue
                    await handler(ws, remetente, envelope)

                except (ValueError, KeyError, AttributeError) as exc:
                    # Um pacote inválido/adulterado é descartado sem derrubar a conexão
                    SecurityAuditor.log_step("API", "Pacote recebido REJEITADO e descartado.", str(exc))

    except asyncio.CancelledError:
        SecurityAuditor.log_step("API", f"Conexão WebSocket encerrada para '{state.username}' (Modo Offline).")
    except Exception as exc:
        SecurityAuditor.log_step("API", f"Desconectado do Relé: {exc}")
    finally:
        state.relay_websocket = None


async def stop_relay_listener() -> None:
    """Encerra a conexão WebSocket com o Relé (coloca o cliente em modo Offline)."""
    if state.relay_websocket is not None:
        try:
            await state.relay_websocket.close()
        except Exception:
            pass
    if state.relay_listener_task and not state.relay_listener_task.done():
        state.relay_listener_task.cancel()
        try:
            await state.relay_listener_task
        except asyncio.CancelledError:
            pass
    state.relay_websocket = None
    state.relay_listener_task = None


async def restart_relay_listener() -> None:
    """Inicia ou reinicia a conexão WebSocket com o Relé após login/registro."""
    await stop_relay_listener()
    state.relay_listener_task = asyncio.create_task(listen_to_relay())
    await asyncio.sleep(0.2)
