# client/backend/src/backend/relay_client.py
import asyncio
import json
import httpx
import websockets
from fastapi import HTTPException

from .audit import SecurityAuditor
from .limits import MAX_WEBSOCKET_FRAME_BYTES
from .session import ReplayError, SecureSession
from .state import RELAY_HTTP_BASE_URL, RELAY_WS_BASE_URL, state
from .storage import LocalStorage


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

    db = LocalStorage(state.username)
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
def _build_key_exchange_envelope(tipo: str, contato: str, sessao: SecureSession) -> dict[str, str]:
    """Monta um envelope KEY_EXCHANGE_* com a chave efêmera ECDH obrigatoriamente assinada com ECDSA."""
    if state.identity_private_key is None:
        raise RuntimeError(
            "Chave privada de identidade ausente: não é possível assinar o handshake ECDH."
        )
    pub_pem, sig = sessao.get_signed_public_key(state.identity_private_key)
    return {
        "type": tipo,
        "from": state.username,
        "to": contato,
        "public_key": pub_pem.decode("utf-8"),
        "signature": sig.hex(),
    }


def _new_secure_session() -> SecureSession:
    identity_key = state.identity_public_key_pem
    return SecureSession(
        my_identity_public_key_pem=identity_key.encode("utf-8") if identity_key else None
    )


async def _establish_from_envelope(sessao: SecureSession, remetente: str, envelope: dict) -> None:
    """Exige e valida a assinatura ECDSA (com TOFU) e deriva a chave de sessão apenas em memória."""
    peer_id_pub = await fetch_and_pin_peer_identity_key(remetente)
    sig_hex = envelope.get("signature")
    if not isinstance(sig_hex, str) or not sig_hex.strip():
        raise ValueError("Assinatura ECDSA ausente no handshake autenticado.")
    try:
        signature = bytes.fromhex(sig_hex)
    except ValueError as exc:
        raise ValueError("Assinatura ECDSA malformada no handshake autenticado.") from exc

    sessao.establish_session(
        peer_public_key_pem=envelope["public_key"].encode("utf-8"),
        signature=signature,
        peer_identity_public_key_pem=peer_id_pub,
    )
    safety_number_detail = (
        f"Safety Number  : {sessao.get_safety_number()} (conferir fora de banda)\n"
        if sessao.my_identity_public_key_pem and sessao.peer_identity_public_key_pem
        else "Safety Number indisponível: as identidades permanentes não estão disponíveis.\n"
    )
    SecurityAuditor.log_step(
        "HANDSHAKE",
        f"SESSÃO E2EE ESTABELECIDA com '{remetente}'.",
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
        return sessao_existente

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
        "Aguardando KEY_EXCHANGE_REPLY.",
    )
    return sessao

async def flush_pending_handshake_messages(contato: str, ws) -> None:
    """
    Assim que o handshake ECDH termina:
    1. Cifra e envia todas as mensagens de saída que aguardavam na fila local.
    2. Decifra e salva mensagens recebidas que tenham chegado antes da conclusão.
    """
    sessao = state.active_sessions.get(contato)
    if not sessao or not sessao.is_established or not state.username:
        return

    pendentes_saida = state.pending_handshake_messages.pop(contato, [])
    for texto in pendentes_saida:
        mensagem = {
            "type": "CHAT_MESSAGE",
            "from": state.username,
            "to": contato,
            "payload": sessao.encrypt(texto).hex(),
        }
        await ws.send(json.dumps(mensagem))
        SecurityAuditor.log_step(
            "API",
            f"Mensagem pendente cifrada e enviada para '{contato}' após conclusão do handshake.",
        )

    pendentes_entrada = state.pending_incoming_ciphertexts.pop(contato, [])
    for payload_hex in pendentes_entrada:
        try:
            texto_limpo = sessao.decrypt(bytes.fromhex(payload_hex))
            SecurityAuditor.log_step("API", f"Mensagem retida de '{contato}' decifrada e salva localmente.")
            LocalStorage(state.username).save_message(contact_username=contato, is_sender=False, content=texto_limpo)
        except Exception as exc:
            SecurityAuditor.log_step("API", f"Erro ao decifrar mensagem retida de {contato}: {exc}")

# =============================================================================
# Handlers de Envelopes Recebidos do Relé
# =============================================================================
async def _handle_error(ws, remetente: str, envelope: dict) -> None:
    SecurityAuditor.log_step("API", "Erro retornado pelo Servidor Relé:", envelope.get("reason", "Erro desconhecido"))


async def _handle_offline_queued(ws, remetente: str, envelope: dict) -> None:
    SecurityAuditor.log_step(
        "API",
        f"Destinatário '{envelope.get('recipient', '?')}' está OFFLINE.",
        f"Pacote {envelope.get('envelope_type', 'PACKET')} guardado com segurança na fila Store-and-Forward do Relé!",
    )


async def _handle_key_exchange_init(ws, remetente: str, envelope: dict) -> None:
    sessao_atual = state.active_sessions.get(remetente)

    if (
        sessao_atual
        and sessao_atual.is_established
        and sessao_atual.peer_public_key_pem == envelope["public_key"].encode("utf-8")
    ):
        SecurityAuditor.log_step("API", f"KEY_EXCHANGE_INIT duplicado de '{remetente}' ignorado.")
        return

    # 2. Resolução de Glare (ambos enviaram KEY_EXCHANGE_INIT simultaneamente):
    # O usuário com menor username em ordem alfabética mantém o seu INIT e espera o REPLY do outro.
    if sessao_atual and not sessao_atual.is_established and state.username:
        if state.username < remetente:
            SecurityAuditor.log_step(
                "API",
                f"Handshake simultâneo detectado com '{remetente}'. Mantendo nosso convite prioritário.",
            )
            return
    SecurityAuditor.banner(
        f"CHAVES 3/4 - HANDSHAKE RECEBIDO DE '{remetente}'",
        "Validando assinatura ECDSA e identidade (TOFU) antes de aceitar a chave efêmera.",
    )
    SecurityAuditor.log_step("HANDSHAKE", f"KEY_EXCHANGE_INIT recebido de '{remetente}'.")
    nova_sessao = _new_secure_session()
    estabelecida = False
    try:
        await _establish_from_envelope(nova_sessao, remetente, envelope)
        estabelecida = True
    finally:
        if not estabelecida:
            nova_sessao.close()
    if sessao_atual:
        sessao_atual.close()
    state.active_sessions[remetente] = nova_sessao

    resposta = _build_key_exchange_envelope("KEY_EXCHANGE_REPLY", remetente, nova_sessao)
    await ws.send(json.dumps(resposta))
    await flush_pending_handshake_messages(remetente, ws)

async def _handle_key_exchange_reply(ws, remetente: str, envelope: dict) -> None:
    sessao = state.active_sessions.get(remetente)
    if not sessao or sessao.is_established:
        return

    SecurityAuditor.log_step("HANDSHAKE", f"KEY_EXCHANGE_REPLY recebido de '{remetente}'.")
    try:
        await _establish_from_envelope(sessao, remetente, envelope)
    except ValueError:
        state.active_sessions.pop(remetente, None)
        raise
    await flush_pending_handshake_messages(remetente, ws)

async def _handle_chat_message(ws, remetente: str, envelope: dict) -> None:
    sessao = state.active_sessions.get(remetente)
    if not sessao or not sessao.is_established:
        SecurityAuditor.log_step(
            "API",
            f"Mensagem cifrada de '{remetente}' recebida antes da conclusão do handshake. Retida no buffer local.",
        )
        if "payload" in envelope:
            state.pending_incoming_ciphertexts.setdefault(remetente, []).append(envelope["payload"])
        return

    try:
        texto_limpo = sessao.decrypt(bytes.fromhex(envelope["payload"]))
    except ReplayError as exc:
        SecurityAuditor.log_step("API", f"REPLAY/mensagem inválida de '{remetente}' descartada.", str(exc))
        return
    SecurityAuditor.log_step("API", f"Nova mensagem recebida de '{remetente}' e salva localmente.")
    LocalStorage(state.username).save_message(contact_username=remetente, is_sender=False, content=texto_limpo)

_ENVELOPE_HANDLERS = {
    "ERROR": _handle_error,
    "OFFLINE_QUEUED": _handle_offline_queued,
    "KEY_EXCHANGE_INIT": _handle_key_exchange_init,
    "KEY_EXCHANGE_REPLY": _handle_key_exchange_reply,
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
    if tipo not in {"KEY_EXCHANGE_INIT", "KEY_EXCHANGE_REPLY", "CHAT_MESSAGE"}:
        raise ValueError(f"Tipo de envelope offline inválido: {tipo}")

    remetente = str(envelope.get("from", "")).strip().lower()
    handler = _ENVELOPE_HANDLERS.get(tipo)
    if handler is None:
        raise ValueError(f"Tipo de envelope offline sem handler: {tipo}")
    await handler(ws, remetente, envelope)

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
