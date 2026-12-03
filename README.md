# 🔐 Shed — Mensageiro Criptografado de Ponta a Ponta (E2EE)

O **Shed** é uma aplicação de mensagens seguras de código aberto projetada com **Criptografia de Ponta a Ponta (E2EE)** de conhecimento zero (*Zero-Knowledge*). O sistema combina **ECDH + ECDSA (curva NIST SECP384R1)** para negociação autenticada de chaves e a cifra de bloco **Serpent (256 bits em modo CBC)** acoplada ao **HMAC-SHA256 (Encrypt-then-MAC)** para confidencialidade e integridade das mensagens.

---

## 🏗️ Arquitetura do Sistema

O projeto é dividido em três camadas independentes para garantir que **chaves privadas e textos em claro jamais saiam do dispositivo do usuário**:

```text
Shed/
├── server/                     # Servidor Relé Central (FastAPI + WebSocket + SQLite + RelayAuditor)
├── client/
│   ├── backend/                # Daemon/API Local do Usuário (FastAPI + Motor Criptográfico + SecurityAuditor)
│   └── frontend/               # Interface Web do Usuário (React 19 + Vite)
├── docs/                       # Documentação arquitetural detalhada
├── TODO.md                     # Quadro Kanban (DONE / DOING / TO-DO) detalhado
└── start-dev.ps1               # Script de inicialização rápida (Relé + 2 Clientes)
```

```mermaid
flowchart LR
    subgraph MaquinaAlice["Dispositivo de Alice"]
        UI_A["Frontend React"] <-->|REST Local| API_A["API Local (:8001)"]
        API_A <--> DB_A[("SQLite Local\n(Histórico + Cofre ECDSA)")]
    end

    subgraph Nuvem["Infraestrutura Não-Confiável"]
        RELE["Servidor Relé (:8000)\nFastAPI + WebSocket\n(Apenas Metadados e Cifras)"]
    end

    subgraph MaquinaBob["Dispositivo de Bob"]
        API_B["API Local (:8002)"] <-->|REST Local| UI_B["Frontend React"]
        API_B <--> DB_B[("SQLite Local\n(Histórico + Cofre ECDSA)")]
    end

    API_A <-->|Pacotes Cifrados Serpent + HMAC| RELE
    RELE <-->|Pacotes Cifrados Serpent + HMAC| API_B
```

---

## 📊 Status do Projeto para a Equipe (DONE / DOING / TO-DO)

### ✅ 1. JÁ FOI FEITO (DONE — Base Funcional e Testada; POC não pronta para produção)

#### 🔒 Motor Criptográfico (`client/backend/src/backend/`)
- **Derivação de Senha Dividida (*Split-Key Password Derivation*)** ([`crypto.py`](client/backend/src/backend/crypto.py)):
  - A senha mestre digitada pelo usuário **nunca é enviada ao Servidor Relé**.
  - O cliente aplica **Argon2id** (64 MiB, 3 iterações, 4 lanes, sal aleatório de 16 bytes por usuário) e depois `HKDF-SHA256` para derivar duas chaves de 256 bits matematicamente independentes:
    1. `local_storage_key`: Fica 100% na máquina local para cifrar a Chave Privada de Identidade e o histórico de mensagens no banco SQLite.
    2. `relay_login_secret`: Enviada ao Servidor Relé para autenticação com hash **Argon2id**.
- **Chaves de Identidade ECDSA + Handshake ECDH Assinado (`SECP384R1`)** ([`crypto.py`](client/backend/src/backend/crypto.py) & [`session.py`](client/backend/src/backend/session.py)):
  - Cada conta gera um par de Chaves de Identidade permanente (`ECDSA`) no momento do registro.
  - O handshake assina participantes, chave efêmera, nonce e timestamp; o reply ecoa o nonce do INIT, o transcript completo alimenta o HKDF e confirmações HMAC nos dois sentidos são exigidas antes de habilitar a sessão.
- **Fixação de Identidade TOFU (*Trust On First Use*)** ([`storage.py`](client/backend/src/backend/storage.py) & [`relay_client.py`](client/backend/src/backend/relay_client.py)):
  - No primeiro contato com um amigo, a API local fixa a Chave de Identidade pública dele na tabela `trusted_identities` com HMAC derivado da `local_storage_key`; permissões do diretório e do SQLite são restritas ao usuário local. Se a chave mudar, a conexão é bloqueada até o usuário comparar o novo fingerprint por um canal independente e confirmar a re-confiança.
- **Cifragem Simétrica Serpent-CBC + Rotação por Época/Direção + Encrypt-then-MAC (`HMAC-SHA256`)** ([`serpent_enc.py`](client/backend/src/backend/serpent_enc.py), [`key_rotations.py`](client/backend/src/backend/key_rotations.py) & [`session.py`](client/backend/src/backend/session.py)):
  - A chave de sessão do ECDH deriva chaves independentes (`enc_key` e `mac_key` de 256 bits) **por época de rotação e por direção** (`remetente->destinatário`) via `HKDF-SHA256`.
  - Cada mensagem recebe um IV aleatório de 16 bytes, é cifrada com **Serpent-CBC** e autenticada com **HMAC-SHA256** sobre `AAD (SKR1+época) + IV + cifra`:
    $$\text{Payload} = \underbrace{\text{SKR1} \parallel \text{época}}_{12\text{B (AAD)}} \;\parallel\; \underbrace{\text{IV}}_{16\text{B}} \;\parallel\; \underbrace{\text{Texto Cifrado (Serpent)}}_{N \times 16\text{B}} \;\parallel\; \underbrace{\text{HMAC-SHA256}}_{32\text{B}}$$
  - O destinatário valida o lacre HMAC em tempo constante **antes** de tentar decifrar qualquer byte.
- **Código de Segurança (*Safety Number*)** ([`session.py`](client/backend/src/backend/session.py)):
  - Impressão digital estável de 6 blocos de 5 dígitos (`SHA-256` das chaves públicas de identidade permanentes ordenadas) para conferência fora de banda; o envio exige confirmação manual e a troca de identidade exige comparação explícita do fingerprint antes da re-confiança.

#### 🌐 Servidor Relé Central (`server/src/server/`)
- **Autenticação Argon2id + JWT + Rate Limit (`OAuth2PasswordBearer`)** ([`auth.py`](server/src/server/auth.py) & [`__init__.py`](server/src/server/__init__.py)):
  - Segredo JWT obrigatório via variável de ambiente `SHED_JWT_SECRET` (mínimo 32 caracteres; recusa iniciar sem segredo ou com valor de desenvolvimento).
  - Registro (`POST /auth/register`), login, rate limit por IP e JWT com claims obrigatórias, expiração, revogação por `jti` e validação no WebSocket (`/ws/{username}` pelo cabeçalho `Authorization: Bearer`).
- **Descoberta de Contatos e Grafo de Amizades** ([`database.py`](server/src/server/database.py)):
  - Busca (`GET /users/search?q=...`), chave de identidade (`GET /users/{user}/identity-key`) e ciclo completo de amizades (`POST /friends/request/{user}`, `POST /friends/accept/{user}`, `POST /friends/reject/{user}`, `DELETE /friends/{user}`, `GET /friends`).
- **Roteamento *Friends-Only*, Limites de Tamanho e Fila Offline (*Store-and-Forward*)** ([`limits.py`](server/src/server/limits.py) & [`database.py`](server/src/server/database.py)):
  - Bloqueia mensagens entre usuários que não são amigos aceitos e aplica limites de tamanho/formato (HTTP 256 KiB, WebSocket 64 KiB, envelope 32 KiB, usernames ASCII 3–32 chars).
  - Armazena pacotes cifrados em `offline_messages` com TTL de 24 horas e limite de 50 mensagens por destinatário (recusando novas mensagens com `OFFLINE_QUEUE_FULL` se cheia), removendo cada item somente após confirmação `OFFLINE_ACK`.
- **CORS Restrito e Auditoria Visual no Terminal do Relé (`RelayAuditor`)** ([`server/src/server/audit.py`](server/src/server/audit.py)):
  - CORS restrito às origens configuradas (`SHED_ALLOWED_ORIGINS` ou origens locais padrão, `allow_credentials=False`).
  - Exibe em tempo real no terminal do servidor todas as autenticações, conexões WebSocket, trocas de chaves e o raio-X dos pacotes cifrados (`Cabeçalho SKR1+época` + `IV` + `Ciphertext Serpent` + `HMAC-SHA256`), sem registrar senhas, hashes, JWTs ou texto claro. A rota `/audit-log` exige autenticação JWT.

#### 🖥️ API Local Modularizada e Otimizada (`client/backend/src/backend/`)
- Código refatorado, sem duplicações e dividido por responsabilidade:
  - [`api.py`](client/backend/src/backend/api.py): Inicialização enxuta do FastAPI, CORS restrito, limite de corpo HTTP (`256 KiB`) e ciclo de vida (`lifespan`).
  - [`routes.py`](client/backend/src/backend/routes.py): Rotas organizadas por domínio (`Autenticação`, `Amigos & Descoberta`, `Chat E2EE`), todas protegidas por Bearer token vinculado ao usuário ativo (`401` sem token / `403` token de outro usuário), incluindo proxy completo de amizades (`request`, `accept`, `reject`, `DELETE`, `list`).
  - [`local_auth.py`](client/backend/src/backend/local_auth.py): Registro/login Split-Key (`Argon2id` + `HKDF`), validação real de Bearer token (`401`/`403`), `OAuth2PasswordBearer` e modo offline (`POST /auth/logout`).
  - [`relay_client.py`](client/backend/src/backend/relay_client.py): Cliente WebSocket autenticado com o JWT do relé, tabela de despacho (`_ENVELOPE_HANDLERS`), helper HTTP centralizado (`relay_request`), confirmação `OFFLINE_ACK`, validação TOFU, persistência limitada de ciphertexts recebidos antes do handshake e quarentena de entregas inválidas.
  - [`state.py`](client/backend/src/backend/state.py), [`storage.py`](client/backend/src/backend/storage.py), [`limits.py`](client/backend/src/backend/limits.py), [`key_rotations.py`](client/backend/src/backend/key_rotations.py) & [`relay_protection.py`](client/backend/src/backend/relay_protection.py): Estado das sessões em memória, persistência SQLite local de identidade/TOFU/histórico (`data/<usuario>_history.db`), validação de limites (texto até 2500 bytes UTF-8), rotação de chaves e janela deslizante anti-replay.
  - [`audit.py`](client/backend/src/backend/audit.py): `SecurityAuditor` colorido por módulo (`[AUTH]`, `[ECDH]`, `[ECDSA]`, `[HANDSHAKE]`, `[TOFU]`, `[SERPENT]`, `[REPLAY]`, `[STORAGE]`, `[API]`) sem exposição de senhas, chaves brutas nem texto claro.
- **Interface React e Camada de Serviços (`client/frontend/`)**:
  - Login/registro, busca de usuários, gestão de convites e amigos, chat com scroll estilizado, tema claro/escuro, modal de Safety Number e fluxo explícito de re-confiança após comparar o fingerprint ([`securityService.js`](client/frontend/src/services/securityService.js)).
- **Forward secrecy por sessão e proteção contra *Replay Attack*** ([`session.py`](client/backend/src/backend/session.py), [`storage.py`](client/backend/src/backend/storage.py)):
  - A chave privada efêmera ECDH é descartada após a derivação; a chave de sessão e os contadores anti-replay ficam apenas em memória. Ao reiniciar ou sair, é necessário um novo handshake.
  - Chaves de sessão legadas persistidas no SQLite são removidas na inicialização. Mensagens cifradas pendentes de uma sessão encerrada não podem ser recuperadas com uma sessão nova.
  - Cada mensagem leva `seq` + `ts` + `sid` dentro do payload autenticado; duplicatas e sequências antigas fora da janela deslizante de 64 posições são rejeitadas. Mensagens fora de ordem dentro da janela são aceitas.
- **Suítes de testes automatizados (96 testes passando)**:
  - **Servidor Relé:** 19 testes (`pytest`).
  - **Cliente Local:** 70 testes (`pytest`, incluindo demonstração dos pilares e controles de segurança).
  - **Frontend:** 7 testes (`vitest`).
  - Veja o acompanhamento completo e as limitações declaradas em [TODO.md](TODO.md).

---

### 🟡 2. SENDO FEITO (DOING — Em Andamento pela Equipe)

- Nenhuma tarefa em andamento no momento.

---

### 🔴 3. AINDA PRECISA SER FEITO (TO-DO — Próximos Passos)

A aplicação é uma **POC acadêmica** e **não deve ser considerada pronta para produção**. Pendências registradas em [TODO.md](TODO.md):
- O transporte de produção exige TLS/WSS no proxy reverso, rejeita conexões sem TLS encaminhado e desativa documentação fora de desenvolvimento; consulte `server/README.md` para configuração e inicialização.
- **P2 (se sobrar tempo):** implementar transações atômicas adicionais e testes de propriedade/fuzz no parser de envelopes. As permissões do SQLite e a autenticação dos pins TOFU foram endurecidas; pins antigos sem MAC exigem re-confiança explícita.
- **Limitações declaradas:** não-repúdio fora do escopo (Opção B: HMAC usa chave compartilhada), protocolo customizado sem auditoria externa (Serpent-CBC + HMAC em vez de AEAD padrão), forward secrecy por sessão (não por mensagem) e visibilidade de metadados no relé.

---

## 🚀 Como Executar e Demonstrar o Projeto (Modo Apresentação)

### Opção 1: Inicialização com 1 Comando (Recomendado)
Na raiz do projeto, execute no PowerShell:
```powershell
.\start-dev.ps1
```

O script cria um segredo JWT temporário e aleatório para o relé se
`SHED_JWT_SECRET` não estiver configurado. Tokens deixam de valer ao reiniciar
o ambiente de desenvolvimento; em produção, configure um segredo persistente
por um gerenciador de segredos.

O script também inicia duas interfaces React independentes para permitir testar
uma conversa entre dois usuários na mesma máquina:

- Frontend 1: `http://127.0.0.1:5173` usa a API local `:8001`.
- Frontend 2: `http://127.0.0.1:5174` usa a API local `:8002`.

Abra uma janela para cada usuário. Não use a mesma porta do frontend para as
duas contas, pois cada usuário precisa manter seu próprio WebSocket conectado
ao relé.
Isso abrirá automaticamente **5 janelas de terminal** (3 de backend/relé e 2 de frontend React), ideais para acompanhar toda a movimentação criptográfica em tempo real:
- **Servidor Relé (`:8000`)**: Mostra os logs do `RelayAuditor` (`[AUTH]`, `[WS]`, `[HANDSHAKE]`, `[E2EE-REDE]` com `SKR1+época`, `IV`, `Ciphertext` e `HMAC`, provando que o servidor só vê dados cifrados).
- **Cliente Local 1 (`:8001`)**: Mostra os logs do `SecurityAuditor` do Usuário 1 (geração de chaves, derivação Argon2id/HKDF, cifragem/decifragem Serpent).
- **Cliente Local 2 (`:8002`)**: Mostra os logs do `SecurityAuditor` do Usuário 2.
- **Frontends React (`:5173` e `:5174`)**: Interfaces web conectadas respectivamente às APIs `:8001` e `:8002`.

Interfaces Swagger UI interativas:
- **Servidor Relé**: `http://127.0.0.1:8000/docs`
- **Cliente Local 1 (Bob)**: `http://127.0.0.1:8001/docs`
- **Cliente Local 2 (Alice)**: `http://127.0.0.1:8002/docs`

### Passo a Passo para Conversar pelo Swagger UI (`/docs`)
1. **Criar Contas e Logar**:
   - Em `http://127.0.0.1:8001/docs`: Execute `POST /auth/register` com `{"username": "bob", "password": "password123"}` e clique no botão verde **Authorize** no topo para logar como `bob`.
   - Em `http://127.0.0.1:8002/docs`: Execute `POST /auth/register` com `{"username": "alice", "password": "password123"}` e clique no botão verde **Authorize** no topo para logar como `alice`.
2. **Tornar-se Amigos**:
   - Na aba de **Alice (`:8002`)**: Execute `POST /friends/request/bob`.
   - Na aba de **Bob (`:8001`)**: Execute `POST /friends/accept/alice`.
3. **Iniciar Handshake e Trocar Mensagens Cifradas**:
   - Na aba de **Alice (`:8002`)**:
     - Execute `POST /chat/start/bob` (ou envie direto em `POST /chat/send/bob`, que negocia o handshake automaticamente!).
     - Confira o código de segurança em `GET /chat/safety-number/bob`.
   - Na aba de **Bob (`:8001`)**:
     - Consulte `GET /chat/history/alice` para ler a mensagem decifrada!
4. **Testar Fila Offline (*Store-and-Forward*) e Forward Secrecy**:
   - **Envio após o handshake:** mensagens não são enfileiradas em claro enquanto o handshake está pendente. Se não houver sessão, o envio inicia o handshake e é recusado até a sessão estabelecer e os usuários confirmarem o Safety Number. Após isso, mensagens cifradas podem usar a fila offline do relé; se a sessão correspondente não existir mais ao receber, a cópia é colocada em quarentena em vez de causar reentrega infinita.
   - **Trade-off de Forward Secrecy:** após já existir uma sessão ativa, se Bob fizer `POST /auth/logout` (descartando a chave de sessão da memória), pacotes cifrados na sessão anterior **não** serão decifráveis numa nova sessão — um novo handshake efêmero será negociado automaticamente.

### Executando os Testes Automatizados
```powershell
# Testes do Servidor Relé
cd server
uv run pytest -v

# Testes do Cliente Local
cd ../client/backend
uv run pytest -v

# Testes do Frontend
cd ../frontend
npm test

# Para ver o log visual completo (Cliente + Relé) da comunicação ponta a ponta no terminal:
cd ../backend
uv run pytest -s tests/test_api_communication.py
```

---

📚 **Documentação Adicional**:
- [Como o Shed Funciona por Dentro (Guia Criptográfico Detalhado)](docs/COMO_FUNCIONA.md)
- [Roteiro de Gravação do Vídeo](ROTEIRO_VIDEO.md)
- [Arquitetura de Autenticação, Descoberta e Gestão de Amigos](docs/AUTHENTICATION_AND_DISCOVERY.md)
- [Quadro Kanban (DONE / DOING / TO-DO) detalhado](TODO.md)
