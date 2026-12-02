# Arquitetura de Autenticação, Descoberta e Gestão de Amigos (Shed)

> **Status:** Arquitetura **implementada** (documento original de design atualizado para refletir o código atual). Para o guia detalhado da criptografia e do estado atual das pendências de segurança, veja [COMO_FUNCIONA.md](COMO_FUNCIONA.md) e [TODO.md](../TODO.md).

Este documento descreve a decisão arquitetural e o modelo de segurança adotados para autenticação, busca de contatos e gerenciamento de amizades no projeto **Shed**, preservando a garantia de Criptografia de Ponta a Ponta (E2EE).

---

## 1. Resumo Executivo & Decisão Arquitetural

**Pergunta Central**: *É seguro utilizar o Servidor Relé (`server/`) para autenticação de contas, busca de pessoas e solicitação de amizade?*

**Resposta**: **Sim, é seguro e é a abordagem padrão recomendada na indústria** (utilizada por Signal, WhatsApp e Matrix).

Na versão inicial da POC, o relé permitia conectar em `/ws/{username}` sem autenticação, abrindo risco de impersonação. Centralizar a autenticação no relé (com **Argon2id + JWT** e **Split-Key** no cliente) resolve esse problema sem enfraquecer o E2EE, respeitando a **separação estrita de responsabilidades**.

---

## 2. Separação de Responsabilidades (Quem Faz o Quê)

O princípio fundamental de um sistema E2EE é a separação entre a **identidade/roteamento** (metadados) e o **conteúdo** (criptografia simétrica):

```
+-------------------------------------------------------------------------+
|                              SERVIDOR RELÉ                              |
|                       (Metadados & Infraestrutura)                      |
|                                                                         |
|  - Cadastro e login de contas (Username + Senha com Argon2/bcrypt)       |
|  - Emissão de tokens de autenticação (JWT)                              |
|  - Diretório de Chaves Públicas de Identidade                           |
|  - Busca de usuários e gestão de amizades (solicitações/bloqueios)     |
|  - Roteamento autenticado de envelopes WebSocket                        |
|  - Fila de mensagens offline (Store-and-Forward)                        |
|                                                                         |
|  * O relé NUNCA tem acesso às chaves privadas ou mensagens decifradas. *|
+-------------------------------------------------------------------------+
                                    |
                    Envelopes Cifrados (Texto Puro Oculto)
                                    |
                                    v
+-------------------------------------------------------------------------+
|                              CLIENTE LOCAL                              |
|                       (Segurança E2EE & Conteúdo)                       |
|                                                                         |
|  - Geração e guarda das Chaves Privadas (ECDH / SECP384R1)              |
|  - Derivação de segredos via HKDF-SHA256                                |
|  - Cifragem/Decifragem Serpent em modo CBC                              |
|  - Geração e validação de autenticidade via HMAC-SHA256                 |
|  - Cálculo do Safety Number (para conferência contra MitM)              |
|  - Armazenamento local do histórico decifrado (SQLite)                  |
+-------------------------------------------------------------------------+
```

---

## 3. Modelo de Ameaças & Medidas de Segurança

Ao adicionar CRUD de usuários no servidor central, quatro riscos principais devem ser endereçados:

### Risco 1: Impersonação e Sequestro de Conexão
* **Ameaça**: Atacante conecta como `bob` e recebe mensagens destinadas a Bob.
* **Solução**: O endpoint WebSocket (`/ws`) passa a exigir um token JWT assinado ou desafio de chave pública gerado no login. Apenas conexões autenticadas abrem canais de recebimento.

### Risco 2: Servidor Malicioso ou Ataque MitM (Substituição de Chave)
* **Ameaça**: Um administrador malicioso no relé substitui a chave pública de Bob pela chave do atacante durante o handshake inicial.
* **Solução**: 
  1. Cada conta cadastra uma **Chave de Identidade Pública** permanente no registro.
  2. O **Safety Number** (já implementado em `SecureSession.get_safety_number()`) permite que Alice e Bob verifiquem por canal externo (voz/QR Code) se estão utilizando as chaves legítimas. Se o relé adulterar as chaves, os números obrigatoriamente divergem.
  3. No primeiro contato, o usuário deve comparar manualmente o Safety Number por esse canal independente antes de compartilhar informações sensíveis. O frontend salva localmente a confirmação e alerta se um número já confirmado mudar; uma mudança exige nova comparação, não confirmação automática.

### Risco 3: Vazamento do Grafo Social (Metadados)
* **Ameaça**: O servidor conhece quem é amigo de quem e os horários das trocas de mensagens.
* **Solução**:
  - *Abordagem Prática (Recomendada para o Shed)*: O servidor gerencia o status de amizade (`PENDING`, `ACCEPTED`), facilitando busca e envio de solicitações.
  - *Abordagem Minimalista*: O servidor mantém apenas o registro de usuários e busca por nome; a lista de amigos aprovados é mantida exclusivamente no SQLite local do cliente (`LocalStorage`), enviando solicitações como payloads E2EE cifrados.

### Risco 4: Usuário Destinatário Desconectado
* **Ameaça**: Se o destinatário não estiver com o WebSocket aberto no momento exato do envio, a mensagem seria descartada silenciosamente.
* **Solução implementada**: O servidor armazena temporariamente o envelope JSON cifrado em uma fila offline limitada (`offline_messages`: TTL de 24 horas e limite de 50 mensagens por usuário) e só remove cada item após confirmação `OFFLINE_ACK` do destinatário.

---

## 4. Esquema de Banco de Dados no Servidor (`server/src/server/database.py`)

O servidor utiliza SQLite (`data/relay.db` ou caminho definido em `SHED_RELAY_DB`) com as seguintes tabelas:

```sql
-- 1. Usuários e Chaves de Identidade
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,          -- Hash Argon2id (via pwdlib) do relay_login_secret
    public_identity_key TEXT,             -- Chave pública de longo prazo em PEM
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 2. Gestão de Amizades e Solicitações
CREATE TABLE IF NOT EXISTS friendships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    requester_username TEXT NOT NULL,
    addressee_username TEXT NOT NULL,
    status TEXT CHECK(status IN ('PENDING', 'ACCEPTED')) NOT NULL DEFAULT 'PENDING',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(requester_username, addressee_username),
    FOREIGN KEY(requester_username) REFERENCES users(username),
    FOREIGN KEY(addressee_username) REFERENCES users(username)
);

-- 3. Mensagens Offline (Store-and-Forward)
CREATE TABLE IF NOT EXISTS offline_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient_username TEXT NOT NULL,
    sender_username TEXT NOT NULL,
    envelope_json TEXT NOT NULL,          -- Envelope JSON contendo o payload cifrado
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

---

## 5. Especificação de Endpoints da API do Servidor

### Autenticação
* `POST /auth/register`
  - **Body**: `{ "username": "alice", "password": "<relay_login_secret>", "public_identity_key": "..." }`
  - Cria o usuário, gera o hash Argon2id e salva a chave de identidade pública.
* `POST /auth/login` (JSON) e `POST /auth/token` (OAuth2 form para Swagger UI)
  - **Body**: `{ "username": "alice", "password": "<relay_login_secret>" }`
  - **Retorno**: `{ "access_token": "<jwt_token>", "token_type": "bearer", "username": "alice" }`
  - Protegidos por rate limit (5 tentativas / 15 min por IP e usuário, `429`) e resposta idêntica para usuário inexistente ou senha errada.

### Busca de Usuários & Amizades
* `GET /users/search?q={termo}`
  - Retorna usuários correspondentes (`[{ "username": "bob", "public_identity_key": "...", "created_at": "..." }]`).
* `GET /users/{target_username}/identity-key`
  - Retorna a chave pública de identidade do contato para validação ECDSA/TOFU.
* `POST /friends/request/{target_username}`
  - Cria solicitação de amizade com status `PENDING` (ou aceita automaticamente se já houver solicitação inversa pendente).
* `POST /friends/accept/{requester_username}`
  - Atualiza solicitação para `ACCEPTED`.
* `POST /friends/reject/{requester_username}`
  - Remove a solicitação pendente (`REJECTED`).
* `DELETE /friends/{friend_username}`
  - Remove o vínculo de amizade.
* `GET /friends`
  - Lista `friends`, `pending_received` e `pending_sent`.

### WebSocket Autenticado
* `WS /ws/{username}`
  - Valida o token JWT enviado no cabeçalho `Authorization: Bearer <access_token>` (com fallback legado `?token=` pendente de remoção no item de transporte seguro em [TODO.md](../TODO.md)).
  - Verifica se o `sub` do JWT corresponde ao `{username}` da rota.
  - Entrega envelopes pendentes da tabela `offline_messages` como `OFFLINE_DELIVERY` e remove cada item após `OFFLINE_ACK`.

---

## 6. Fluxo de Execução com o Cliente Local

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Usuário (Alice)
    participant ClientAPI as API Local (Port 8001)
    participant Relay as Servidor Relé (Port 8000)
    actor Bob as Usuário (Bob)

    Alice->>ClientAPI: Login / Iniciar App
    ClientAPI->>ClientAPI: Split-Key (Argon2id + HKDF) → local_storage_key & relay_login_secret
    ClientAPI->>Relay: POST /auth/login (relay_login_secret)
    Relay-->>ClientAPI: Retorna JWT Token
    ClientAPI->>Relay: Abre WebSocket (/ws/alice + Authorization: Bearer JWT)
    Relay-->>ClientAPI: Conexão Estabelecida + Envia OFFLINE_DELIVERY pendentes
    ClientAPI->>Relay: OFFLINE_ACK (por mensagem processada)

    Alice->>ClientAPI: Buscar usuário "bob"
    ClientAPI->>Relay: GET /users/search?q=bob
    Relay-->>ClientAPI: Lista de resultados
    ClientAPI-->>Alice: Mostra Bob na interface

    Alice->>ClientAPI: Adicionar Bob
    ClientAPI->>Relay: POST /friends/request/bob
    Relay-->>Bob: Solicitação registrada (pending_received)

    Note over ClientAPI,Relay: Ao aprovar a amizade, o handshake ECDH assinado com ECDSA + Serpent inicia normalmente
```

---

## 7. Status da Implementação

1. **Fase 1 (Servidor - Banco & Auth)** — ✅ Concluída (`pwdlib` com Argon2id, `PyJWT` com `SHED_JWT_SECRET` obrigatório, SQLite em `server/src/server/database.py`, endpoints `/auth/register`, `/auth/login`, `/auth/token` e rate limit).
2. **Fase 2 (Servidor - Proteção do WebSocket & Fila Offline)** — ✅ Concluída (`/ws/{username}` com validação JWT, limites de tamanho/formato, fila offline limitada a 50 mensagens / TTL 24h e exclusão via `OFFLINE_ACK`).
3. **Fase 3 (Servidor - Gestão de Amigos)** — ✅ Concluída (busca, consulta de chave pública de identidade, ciclo completo de amizades e roteamento *Friends-Only*).
4. **Fase 4 (Cliente Local & Frontend)** — ✅ Concluída (API modular em `client/backend/src/backend/`, autenticação Bearer nas rotas locais, proxy de amizades, `listen_to_relay` com cabeçalho `Authorization: Bearer` e interface React integrada).

Pendências remanescentes de produção (TLS/WSS, remoção do fallback `?token=`, cifragem do histórico local em repouso, revogação de JWT) são rastreadas em [TODO.md](../TODO.md).
