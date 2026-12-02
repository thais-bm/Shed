# 🎬 Roteiro do Vídeo – Shed (Trabalho 1 + Trabalho 2)

> **Entrega:** até **04/12** — **somente 1 integrante** posta a atividade e **identifica todos os membros da equipe**.
> **Limite:** **30 min** no máximo. **Alvo:** **27 min** (3 min de folga).
> **Escopo unificado (fecha as 2 notas):**
> - **Trabalho 1:** TODAS as funcionalidades da aplicação + **Confidencialidade** (algoritmo **Serpent-CBC + HMAC-SHA256**) + **TODAS as evidências de criação e compartilhamento das chaves**.
> - **Trabalho 2:** TODAS as funcionalidades + **EVIDÊNCIAS** que validem os **3 pilares da Segurança da Informação**: **Confidencialidade**, **Integridade** e **Autenticidade** (além de controles bônus de Disponibilidade e declaração de Não-repúdio).
>
> **Frase-âncora (repetir ao longo do vídeo):** *"O relé nunca vê texto em claro, nunca vê a senha e nunca vê uma chave privada — e vamos provar cada pilar na tela."*

---

## 0. Como usar este documento

- 📖 **Material de apoio:** antes de gravar, revisem [docs/COMO_FUNCIONA.md](docs/COMO_FUNCIONA.md) e o [TODO.md](TODO.md) (todos os itens de **P0**, **P1 – Protocolo criptográfico** e limites/fila offline de **P1 – Disponibilidade** estão concluídos e cobertos por testes).
- Cada **Parte** tem um apresentador — preencham os nomes na tabela abaixo.
- Frases em *itálico* são sugestões de fala (falem com naturalidade, sem decorar).
- 💡 = dica de gravação. ⚠️ = cuidado para não contradizer o código.

| Parte | Tempo | Tema e Pilares Enfatizados | Apresentador |
|---|---|---|---|
| 1 | 0:00–3:30 | Abertura, equipe, arquitetura e mapa dos 3 pilares | _______ |
| 2 | 3:30–8:30 | Cadastro, login e **criação das chaves** (Split-Key Argon2id + ECDSA + Auth real) | _______ |
| 3 | 8:30–14:00 | Amizades e **compartilhamento das chaves** (ECDH + ECDSA obrigatório + TOFU + Safety Number) | _______ |
| 4 | 14:00–19:30 | Mensagens (**Serpent-CBC + HMAC direcional + rotação**), raio-X, **Forward Secrecy** e fila offline | _______ |
| 5 | 19:30–25:00 | **Evidências de ataques e defesas** (demo guiada via `pytest -s` + 96 testes), não-repúdio e limitações | _______ |
| 6 | 25:00–27:00 | Encerramento e tabela final de evidências | (Apresentador 1) |

---

## 1. Preparação (antes de gravar)

### 1.1 Ambiente limpo
1. Apague os bancos de teste: `server/data/relay.db` e `client/backend/data/*.db`.
   - ⚠️ **Importante:** como o sal aleatório do Argon2id (`kdf_salt`) fica no banco local do cliente, **sempre apague os dois lados juntos** ao limpar o ambiente.
2. Na raiz do projeto, execute: `.\start-dev.ps1` (sobe Relé `:8000` com `SHED_JWT_SECRET` gerado na hora, Cliente 1 `:8001`, Cliente 2 `:8002`, Frontend 1 `:5173` e Frontend 2 `:5174`).
3. Aguarde as 5 janelas abrirem e confirme que o Relé e os clientes estão de pé.

### 1.2 Organização da tela
- **Esquerda:** navegador com **2 janelas lado a lado** — **Alice** (`http://127.0.0.1:5173`) e **Bob** (`http://127.0.0.1:5174`).
- **Direita:** 3 terminais visíveis — **Relé (:8000)**, **Cliente 1 – Alice (:8001)** e **Cliente 2 – Bob (:8002)**.
- 💡 Fonte do terminal em 16–18 pt; zoom do navegador em 110–125%. Dê `cls`/`clear` nos terminais antes de começar cada parte.

### 1.3 Arquivos abertos no editor (para mostrar só os trechos-chave)
- `client/backend/src/backend/crypto.py` (Argon2id Split-Key + ECDSA + ECDH)
- `client/backend/src/backend/serpent_enc.py` e `key_rotations.py` (Serpent-CBC + HMAC-SHA256 + chaves por época/direção)
- `client/backend/src/backend/session.py` (assinatura obrigatória, anti-replay janela 64, Safety Number estável, Forward Secrecy)
- `client/backend/src/backend/local_auth.py` (validação real de Bearer token 401/403)
- `server/src/server/auth.py` (JWT sem padrão, Argon2id, Rate Limit 429)

### 1.4 Ferramenta para inspecionar o SQLite
Tenha o **DB Browser for SQLite** (ou CLI `sqlite3`) pronto para abrir `client/backend/data/alice_history.db` (e `bob_history.db`):
- `local_identity`: mostra `encrypted_private_key_pem` (cifrada, ilegível) e `kdf_salt` (16 bytes aleatórios — diferente entre Alice e Bob mesmo com a mesma senha).
- `trusted_identities`: chave pública fixada via TOFU.
- `messages`: histórico local.
- **Ausência de `established_sessions`:** provar que nenhuma chave de sessão fica gravada em disco (**Forward Secrecy por sessão**).

### 1.5 Como ler os terminais (explique brevemente no vídeo)
- **Fingerprints curtos** (8 bytes do SHA-256, ex.: `A1B2 C3D4 E5F6 0718`) permitem comparar chaves entre terminais **sem jamais imprimir uma chave bruta**.
- **Logs sem segredos:** nem senha, nem hash Argon2, nem JWT (WebSocket agora autentica via cabeçalho `Authorization: Bearer`, fora da URL), nem chaves brutas, nem texto claro das mensagens aparecem nos logs!
- **Fases em ordem cronológica:** `CHAVES 1/4` Split-Key Argon2id → `2/4` Identidade ECDSA → `3/4` Handshake ECDH assinado → `4/4` Segredo compartilhado.

---

## 2. Regras gerais de fala

**Faça:**
- Em cada demonstração, diga **qual pilar está sendo validado**, **o que acontece** e **qual é a evidência na tela**.
- Aponte com o mouse para os fingerprints, IVs e status HTTP (`200`, `401`, `403`, `429`).
- Seja transparente sobre as limitações (não-repúdio fora do escopo, metadados visíveis no relé, histórico local em texto claro).

**Evite:**
- Dizer *"é 100% seguro"* ou *"inquebrável"*.
- Falar que a sessão é persistida no SQLite (**não é mais!** Agora temos *Forward Secrecy por sessão*).
- Falar que o Split-Key usa só HKDF (**agora usa Argon2id + sal aleatório + HKDF**).
- Falar que o anti-replay não aceita fora de ordem (**agora usa janela deslizante de 64**).

---

# PARTE 1 – Abertura, Arquitetura e Mapa dos 3 Pilares (0:00–3:30)

**Objetivo:** apresentar a equipe, a arquitetura do Shed e como o sistema garante os **3 pilares** (Confidencialidade, Integridade e Autenticidade).

### Slide 1 – Apresentação da Equipe e Contexto (≈0:45)
- Identificar todos os integrantes da equipe.
- *"O Shed é uma POC de mensageria com Criptografia de Ponta a Ponta (E2EE). Escolhemos a cifra de bloco **Serpent-256 em modo CBC** combinada com **HMAC-SHA256 (Encrypt-then-MAC)**."*
- *"Neste vídeo único vamos mostrar todas as funcionalidades e provar com evidências ao vivo e testes automatizados: a criação e compartilhamento das chaves (Trabalho 1) e os 3 pilares — Confidencialidade, Integridade e Autenticidade (Trabalho 2)."*

### Slide 2 – Arquitetura em 3 Camadas (≈1:15) ⭐
```text
[ Frontend React ] --HTTP + Bearer JWT--> [ API Local (FastAPI) ] --WS (Bearer) / HTTP--> [ Relé Central (FastAPI) ]
  (sem chaves)                             gera chaves, assina,                            autentica (Argon2+JWT),
                                           cifra e decifra                                 amizades e roteia cifras
                                           SQLite local (cofre + TOFU)                     SQLite (contas, amigos, offline)
```
- *"Cada usuário roda a sua própria API Local (`:8001` para Alice, `:8002` para Bob). O navegador não toca em chaves privadas, e o Relé (`:8000`) só enxerga metadados, chaves públicas e pacotes cifrados."*

### Slide 3 – Mapa dos 3 Pilares + Evidências (≈1:30) ⭐

| Pilar | Mecanismos no Shed | Evidências que vamos mostrar |
|---|---|---|
| **Confidencialidade** | **Serpent-256 CBC**, Split-Key com **Argon2id + sal aleatório**, **Forward Secrecy** por sessão, rotação por época, logs sem segredos | Raio-X no Relé (só `SKR1 + IV + cifra + HMAC`), cofre SQLite cifrado, zero segredos/plaintext nos logs, sessão antiga não decifra após logout |
| **Integridade** | **Encrypt-then-MAC (HMAC-SHA256)** sobre `AAD (SKR1+época) + IV + cifra`, chaves independentes por direção, **anti-replay** (`seq`+`ts`+`sid` + janela deslizante de 64), **CORS restrito** | Teste alterando 1 bit no cabeçalho, no IV e na cifra rejeitado **antes** de decifrar; replay/reflexão bloqueados; origem CORS estranha rejeitada |
| **Autenticidade** | **ECDSA SECP384R1** obrigatório no handshake ECDH, **TOFU**, **Safety Number estável**, **Argon2id + JWT** (sem segredo padrão), validação real de Bearer na API local e auditoria | Handshake sem assinatura ou MitM recusado; TOFU bloqueia troca de identidade; Safety Number igual nos 2 navegadores; API retorna `401` sem token e `403` para token de outro usuário |

*Bônus de Disponibilidade:* Rate Limit em login/registro (`429`) + erro idêntico para usuário inexistente/senha errada + limites de tamanho/formato (`413`/`1009`/`422`) + fila offline limitada (50 mensagens / TTL 24h / `OFFLINE_ACK`).

**Transição:** *"Vamos começar pela criação das chaves e autenticação no cadastro e login."*

---

# PARTE 2 – Cadastro, Login e Criação das Chaves (3:30–8:30)

**Pilares:** Trabalho 1 (Criação das chaves) + **Confidencialidade** + **Autenticidade**.
**Preparação:** terminais limpos (`cls`). Navegador da Alice na tela de cadastro.

### Passo a passo da demo
1. **Cadastrar `alice`** no navegador (`:5173`) com uma senha de exemplo (ex.: `SenhaDemo123!`).
2. Mostrar no **terminal do Cliente 1 (Alice)**:
   - **`CHAVES 1/4 - SPLIT-KEY DA SENHA (ARGON2ID + HKDF-SHA256)`**: mostrar o algoritmo (**Argon2id** 64 MiB, 3 iterações, 4 lanes, sal aleatório de 16 B) + fingerprints distintos de `local_storage_key` e `relay_login_secret`.
   - **`CHAVES 2/4 - IDENTIDADE PERMANENTE DA CONTA (ECDSA)`**: curva `SECP384R1` (384 bits), fingerprint da chave pública, chave privada cifrada no SQLite.
3. Mostrar no **terminal do Relé (`:8000`)**:
   - **`REGISTRO DE CONTA 'alice' NO RELÉ`**: mesmo fingerprint do `relay_login_secret`, mesmo fingerprint da chave pública ECDSA, e **`Armazenado: hash Argon2id (omitido dos logs)`** — provando que o Relé **nunca recebe a senha** nem vaza o hash nos logs.
   - Apontar também a linha do WebSocket: `"WebSocket /ws/alice" [accepted]` — **sem `?token=...` na URL**, pois o JWT vai no cabeçalho `Authorization: Bearer`.
4. **Cadastrar `bob`** no navegador (`:5174`) usando **a mesma senha** (`SenhaDemo123!`).
   - Mostrar no terminal do Bob que o fingerprint do sal e das chaves derivadas é **completamente diferente** do da Alice (prova do sal aleatório por conta!).
5. Abrir rapidamente `crypto.py` (`PasswordKeyDeriver.derive_master_keys`) para mostrar o código do Argon2id + HKDF.
6. Abrir o SQLite `alice_history.db` → tabela `local_identity`:
   - Mostrar `encrypted_private_key_pem` (`-----BEGIN ENCRYPTED PRIVATE KEY-----`, ilegível sem a senha) e `kdf_salt` (16 bytes aleatórios).
7. **Demonstrar Login, Logout e Autenticação real**:
   - Na Alice, clicar em **Sair** e entrar de novo com senha errada → mostrar alerta de erro na interface.
   - Entrar com a senha correta → login validado via Argon2id e novo JWT emitido.
   - *(Opcional rápido no terminal)* Rodar 2 `curl` rápidos:
     - `curl -i http://127.0.0.1:8001/friends` → **`401 Unauthorized`** (API local protegida!).
     - `curl -i http://127.0.0.1:8000/audit-log` → **`401 Unauthorized`** (auditoria protegida!).

### O que falar
- *"A senha mestre nunca sai da máquina. Primeiro ela passa por **Argon2id com sal aleatório de 16 bytes por usuário**, o que protege contra força bruta offline. Depois o HKDF separa em duas chaves independentes de 256 bits: `local_storage_key` para o cofre SQLite e `relay_login_secret` para autenticar no Relé."*
- *"Mesmo cadastrando Alice e Bob com a mesma senha, os sais aleatórios geram derivações totalmente diferentes — acabamos de provar pelos fingerprints."*
- *"No Relé, o segredo JWT não tem valor padrão no código: se `SHED_JWT_SECRET` não for configurado, o servidor recusa iniciar."*

**Transição:** *"Com as identidades criadas e autenticadas, vamos ver como Alice e Bob viram amigos e compartilham a chave de sessão."*

---

# PARTE 3 – Amizades e Compartilhamento das Chaves (8:30–14:00)

**Pilares:** Trabalho 1 (Compartilhamento das chaves) + **Autenticidade**.
**Preparação:** terminais limpos (`cls`). Alice e Bob logados.

### Passo a passo da demo
**Bloco A – Funcionalidades de Amizade e Interface (≈1:30)**
1. Mostrar a alternância de **tema claro / escuro** na interface.
2. Alice busca `bob` na barra de busca e envia pedido de amizade → mostrar o botão mudar para **"Pendente"**.
3. Bob vê o pedido pendente na barra lateral e clica em **Aceitar** (mencionar também os botões de **Recusar** e que a remoção `DELETE /friends/{contato}` existe na API/Swagger e encerra a sessão E2EE).
4. Mostrar o log `[FRIENDS]` no Relé (*Roteamento Friends-Only liberado*).

**Bloco B – Handshake ECDH Assinado + TOFU (≈3:00) ⭐**
5. Alice seleciona `bob` (dispara o handshake automático) e envia a primeira mensagem (ou clicar no contato já inicia `KEY_EXCHANGE_INIT`).
6. Pausar e narrar a sequência nos 3 terminais:
   - **Cliente 1 (Alice):** `CHAVES 3/4 - HANDSHAKE COM 'bob'` → gera par **efêmero ECDH** (`SECP384R1`) → **assina obrigatoriamente com ECDSA-SHA256** → envia `KEY_EXCHANGE_INIT`.
   - **Relé:** `INICIANDO troca de chaves` com o **mesmo fingerprint** da chave efêmera da Alice e a assinatura ECDSA.
   - **Cliente 2 (Bob):** consulta a chave de identidade pública da Alice no Relé → **`[TOFU]` fixa a identidade da Alice** no SQLite → **`[ECDSA]` valida a assinatura** → responde `KEY_EXCHANGE_REPLY` assinado.
   - **Cliente 1 (Alice):** fixa a identidade do Bob (TOFU) e valida a assinatura ECDSA dele.
   - **Ambos os clientes:** `CHAVES 4/4 - SEGREDO COMPARTILHADO` → **comparar os fingerprints da chave de sessão**: são **idênticos** nos dois clientes e **nunca apareceram no Relé**!
   - Apontar também a linha no log: *"A chave de sessão permanece somente em memória; a chave privada ECDH efêmera foi descartada."*

**Bloco C – Safety Number Estável (≈1:00)**
7. Alice e Bob clicam em **"Ver Safety Number"**.
8. Mostrar os **6 blocos de 5 dígitos idênticos** nas duas janelas.

### O que falar
- *"ECDH sozinho não garante autenticidade: um atacante no meio poderia trocar as chaves públicas. Por isso, todo handshake no Shed exige assinatura **ECDSA** com a chave de identidade permanente; qualquer pacote sem assinatura ou com assinatura inválida é recusado imediatamente."*
- *"O **TOFU** fixa a identidade no primeiro contato (`trusted_identities` no SQLite) e bloqueia trocas futuras. Para cobrir o primeiro contato contra um Relé malicioso, o **Safety Number** é calculado a partir das identidades permanentes e conferido fora de banda — ele continua estável entre sessões legítimas e diverge se a identidade mudar."*

**Transição:** *"Agora com o canal autenticado, vamos ver o Serpent + HMAC em ação, o raio-X no Relé e o Forward Secrecy."*

---

# PARTE 4 – Mensagens: Serpent-CBC + HMAC, Raio-X, Forward Secrecy e Offline (14:00–19:30)

**Pilares:** Trabalho 1 (Algoritmo Serpent) + **Confidencialidade** + **Integridade**.
**Preparação:** terminais limpos (`cls`). Arquivos `serpent_enc.py` e `key_rotations.py` abertos.

### Passo a passo da demo
**Bloco A – Código do Algoritmo (≈1:15)**
1. Mostrar rapidamente em `serpent_enc.py` + `key_rotations.py`:
   - Derivação de chaves por **época de rotação** e por **direção** (`Alice->Bob` usa `enc_key`/`mac_key` totalmente diferentes de `Bob->Alice`).
   - Formato do pacote na rede:
     **`Cabeçalho SKR1 + época (12 B) ‖ IV aleatório (16 B) ‖ Cifra Serpent-CBC (N × 16 B) ‖ HMAC-SHA256 (32 B)`**
   - `decrypt_message`: valida o `HMAC-SHA256` sobre `AAD (SKR1+época) + IV + cifra` em tempo constante **antes** de chamar `serpent_cbc_decrypt`.

**Bloco B – Mensagens ao vivo + Raio-X no Relé + Logs sem segredos (≈2:00) ⭐**
2. Alice envia: **`Olá Bob, teste confidencial com Serpent!`**
3. **Terminal da Alice:** `[REPLAY]` (`seq=1`, `ts`, `sid` dentro do texto cifrado) + `[SERPENT] CIFRANDO` mostrando o **IV aleatório (16 B)**, a cifra e o HMAC.
4. **Terminal do Relé:** `E2EE-REDE: Mensagem cifrada atravessando o Servidor Relé!`
   - ⭐ **Apontar com o mouse:** `Cabeçalho (SKR1+época)`, o **`IV (16 bytes)` é IDÊNTICO ao do terminal da Alice**, e `Texto limpo no Relé: [ILEGÍVEL]`.
5. **Terminal do Bob:** `HMAC VÁLIDO ANTES de decifrar`, `Payload decifrado (conteúdo omitido dos logs por confidencialidade)` e `[REPLAY] seq=1 ACEITO`.
   - ⭐ **Evidência P0 (Sem segredos nos logs):** destacar que o texto *"Olá Bob, teste confidencial com Serpent!"* aparece **apenas na interface do chat**, e em **nenhum dos 3 terminais**!
6. Bob responde para Alice (e envie algumas mensagens rápidas se quiser mostrar o **scroll da conversa**).

**Bloco C – Forward Secrecy por Sessão + Safety Number Estável (≈1:30) ⭐**
7. Mostrar no DB Browser (`alice_history.db`) que **não existe tabela `established_sessions`** — nenhuma chave de sessão é gravada em disco.
8. Bob clica em **Sair** (logout) e faz **Login novamente**.
9. Bob envia nova mensagem para Alice:
   - Nos terminais, ocorre automaticamente um **novo handshake efêmero ECDH** com uma **nova chave de sessão** (fingerprint diferente!).
   - Abrir o **Safety Number** nos dois navegadores: continua **exatamente o mesmo** (porque depende das identidades permanentes, não das chaves efêmeras!).
   - Explicar: *"Se alguém tivesse gravado o tráfego da sessão anterior e hoje invadisse a máquina, não existe chave em disco capaz de decifrar as mensagens antigas."*

**Bloco D – Fila Offline / Store-and-Forward (≈0:45)**
10. Demonstrar o fluxo de fila offline implementado pela equipe (ou, com Bob offline **antes** de estabelecer sessão, Alice enviar mensagem e o Relé mostrar `GUARDADO NA FILA OFFLINE` com pacote cifrado / `KEY_EXCHANGE_INIT`).
    - ⚠️ **Nota técnica importante (não errar ao vivo!):** por causa do **Forward Secrecy por sessão**, se Bob fizer *logout* (descartando a sessão em memória) enquanto Alice ainda manda pacotes cifrados na sessão antiga, esses pacotes **não podem** ser decifrados numa sessão nova — cite isso como trade-off consciente de segurança (Forward Secrecy sem ratchet assíncrono / X3DH, que fica como trabalho futuro).

**Transição:** *"Agora vamos provar, com ataques simulados e testes automatizados, que o sistema realmente rejeita cada violação dos 3 pilares."*

---

# PARTE 5 – Evidências de Ataques, Testes Automatizados e Limitações (19:30–25:00)

**Objetivo:** apresentar provas objetivas e reproduzíveis para cada pilar (Confidencialidade, Integridade, Autenticidade + Disponibilidade).

**Preparação:** um terminal limpo na raiz do projeto.

### Bloco A – Demo guiada por pilar via terminal (`test_demo_pilares.py`) + Suítes completas (≈3:30) ⭐

Rode primeiro o script didático [test_demo_pilares.py](client/backend/tests/test_demo_pilares.py) — ele executa o código real do Shed passo a passo com banners coloridos no terminal (você pode rodar tudo de uma vez **ou** um bloco por vez com `-k`):

```bash
# Windows PowerShell (a partir da raiz do projeto)
# Rodar um bloco por vez (ótimo para ir narrando sem rolar muita tela):
client\backend\.venv\Scripts\python -m pytest -s client\backend\tests\test_demo_pilares.py -k chaves
client\backend\.venv\Scripts\python -m pytest -s client\backend\tests\test_demo_pilares.py -k confidencialidade
client\backend\.venv\Scripts\python -m pytest -s client\backend\tests\test_demo_pilares.py -k integridade
client\backend\.venv\Scripts\python -m pytest -s client\backend\tests\test_demo_pilares.py -k autenticidade

# Ou todos os 4 blocos em sequência (~1 segundo):
client\backend\.venv\Scripts\python -m pytest -s client\backend\tests\test_demo_pilares.py
```

O que apontar em cada bloco no terminal:
- **`-k chaves` (Trabalho 1):** mesma senha gera sais e chaves Argon2id distintas; cofre SQLite abre com senha certa e rejeita errada; chave de sessão ECDH idêntica nos dois lados sem trafegar; Safety Number igual.
- **`-k confidencialidade`:** raio-X `SKR1+época | IV | Cifra | HMAC` sem texto claro; rotação por época (`5` vs `6`); Forward Secrecy (chaves zeradas, sem `established_sessions`, nova sessão rejeita pacote antigo); zero vazamento nos logs.
- **`-k integridade`:** chaves direcionais (`Alice->Bob != Bob->Alice`); 1 bit alterado em `Cabeçalho`, `IV` e `Cifra` rejeitado pelo HMAC **antes** de `serpent_cbc_decrypt` ser chamado; anti-replay (janela de 64, duplicata, reflexão e timestamp futuro); CORS bloqueando `http://evil.example`.
- **`-k autenticidade`:** handshake sem assinatura recusado; MitM barrado por ECDSA; MitM no 1º contato detectado pela divergência do Safety Number; TOFU bloqueando troca de identidade; Safety Number estável entre sessões; API local retornando `401` (anônimo) e `403` (token de outro usuário).

Em seguida, rode o resumo das 3 suítes completas (**96 testes passando**):

```bash
client\backend\.venv\Scripts\python -m pytest -q client\backend\tests
server\.venv\Scripts\python -m pytest -v server\tests
npm --prefix client\frontend test -- --run
```

Destacar nos testes do **Servidor Relé** (`19 passed`) e **Frontend** (`7 passed`):
- **Autenticidade / Confidencialidade:** `test_server_startup_requires_a_secure_jwt_secret`, `test_audit_log_requires_authentication`, `test_relay_audit_logs_do_not_expose_secrets_and_parse_skr1_iv`.
- **Integridade:** `test_relay_cors_rejects_unknown_origin`.
- **Disponibilidade (bônus):** `test_login_uses_same_error_for_unknown_user_and_wrong_password`, `test_login_and_oauth_token_share_ip_and_username_limits` (`429`), `test_offline_queue_limit_expiration_and_ack`, `test_websocket_refuses_new_offline_message_when_queue_is_full` e `test_http_and_websocket_size_limits` (`413`/`1009`).
- **Frontend:** envio automático de `Authorization: Bearer`, tratamento de erro de login e diálogo de Safety Number.

### Bloco B – Não-Repúdio e Limitações Declaradas (≈1:30)
Mostrar em um slide curto (demonstra maturidade técnica):
- **Não-repúdio (decisão explícita — Opção B):** *Fora do escopo desta POC.* O `HMAC-SHA256` usa chave compartilhada entre Alice e Bob; ele autentica o canal entre os dois, mas não serve como prova jurídica de autoria para terceiros (para isso seria necessário assinar cada mensagem com ECDSA).
- **Limitações conhecidas e trabalhos futuros:**
  1. **Protocolo customizado:** Serpent-CBC + HMAC foi escolha acadêmica da equipe; em produção prefere-se um AEAD padronizado (ex.: AES-GCM ou ChaCha20-Poly1305) e protocolo auditado (Signal/Double Ratchet).
  2. **Forward secrecy por sessão (não por mensagem):** um ratchet completo (Double Ratchet) com pré-chaves (X3DH) resolveria tanto forward secrecy por mensagem quanto entrega offline após logout.
  3. **Histórico local (`messages`) em texto claro no SQLite:** a cifragem protege o trânsito, o Relé e o cofre da chave privada; cifrar o histórico em repouso com `local_storage_key` é melhoria futura.
  4. **Metadados no Relé:** o Relé ainda enxerga quem conversa com quem, horários e tamanho dos pacotes.
  5. **Transporte TLS/WSS em produção:** em ambiente local de apresentação rodamos em `127.0.0.1` sem certificado TLS; em produção seria obrigatório HTTPS/WSS.

**Transição:** *"Para encerrar, um resumo conectando cada requisito da disciplina às evidências que mostramos."*

---

# PARTE 6 – Encerramento (25:00–27:00)

### Slide Final – Resumo das Evidências (≈1:30)

| Requisito / Pilar | O que implementamos | Evidência mostrada no vídeo |
|---|---|---|
| **Trabalho 1 – Criação das chaves** | Split-Key (**Argon2id** + sal aleatório 16 B + HKDF) e Identidade **ECDSA SECP384R1** | `CHAVES 1/4` e `2/4`, fingerprints distintos para mesma senha, SQLite `local_identity` cifrado + `kdf_salt` |
| **Trabalho 1 – Compartilhamento** | **ECDH efêmero** assinado com **ECDSA**, **TOFU** e **Safety Number** | `CHAVES 3/4` e `4/4`, fingerprints iguais nos clientes e ausentes no Relé, Safety Number igual nos 2 navegadores |
| **Confidencialidade** | **Serpent-256 CBC**, chaves por época/direção, **Forward Secrecy**, logs sem segredos | Raio-X no Relé (IV idêntico, cifra ilegível), zero texto/senha/JWT nos logs, sessão antiga não decifra após logout |
| **Integridade** | **Encrypt-then-MAC (HMAC-SHA256)** sobre `AAD+IV+cifra`, **anti-replay** janela 64, **CORS restrito** | Teste de 1 bit alterado rejeitado antes de decifrar (`header`/`iv`/`ciphertext`), replay rejeitado, CORS bloqueando origem externa |
| **Autenticidade** | **ECDSA obrigatório** no handshake, **TOFU**, **Safety Number estável**, **Argon2 + JWT** (sem padrão), Bearer real na API local e auditoria | Handshake sem assinatura/MitM recusado, TOFU bloqueia troca, rotas retornam `401`/`403`, startup falha sem `SHED_JWT_SECRET` |
| **Bônus & Limitações** | Rate limit (`429`), erro idêntico no login, limites de tamanho (`413`/`1009`/`422`), fila offline limitada (50 msgs / 24h / ACK) e **Não-repúdio** declarado fora do escopo | Testes do Relé e Cliente (`96 passed`) + declaração explícita das limitações |

- Fechar agradecendo e reforçando os nomes da equipe.

---

## 3. Checklist Final de Conferência (antes de subir o vídeo até 04/12)

- [ ] **Duração total ≤ 30 minutos**
- [ ] **Identificação de todos os integrantes** na postagem e no início do vídeo (apenas 1 integrante posta)
- [ ] **Todas as funcionalidades mostradas:** cadastro, login, logout, busca, pedido pendente, aceitar/recusar (e mencionar remover), chat bidirecional, scroll, tema claro/escuro, modal Safety Number, fila offline
- [ ] **Criação das chaves (T1):** Argon2id + sal aleatório diferente para mesma senha + chave privada cifrada no SQLite + Relé sem senha e sem hash nos logs
- [ ] **Compartilhamento das chaves (T1):** ECDH efêmero + assinatura ECDSA obrigatória + TOFU + chave de sessão igual nos 2 clientes + Safety Number igual nos 2 navegadores
- [ ] **Confidencialidade (T2):** código Serpent-CBC + raio-X no Relé (IV batendo com cliente, sem plaintext) + zero segredos/JWT/plaintext nos 3 terminais + Forward Secrecy (sem `established_sessions` no SQLite)
- [ ] **Integridade (T2):** Encrypt-then-MAC (chaves por direção, 1 bit alterado em `header`/`iv`/`ciphertext` rejeitado antes de decifrar) + anti-replay (janela 64, reflexão, timestamp) + CORS restrito
- [ ] **Autenticidade (T2):** handshake sem assinatura/MitM recusado + TOFU + Safety Number estável entre sessões + API local e `/audit-log` retornando `401`/`403` + `SHED_JWT_SECRET` obrigatório
- [ ] **Não-repúdio e limitações** declarados explicitamente

---

## 4. Plano B (se algo travar na gravação)
- **Relé não sobe:** confirme `SHED_JWT_SECRET` com ≥ 32 caracteres (o `start-dev.ps1` gera automaticamente) e porta `8000` livre.
- **Erro `401` após reiniciar o Relé:** o `start-dev.ps1` gera um segredo JWT novo a cada execução; faça **Sair** e **Entrar** novamente no navegador.
- **Login falha após apagar só um banco:** apague `server/data/relay.db` **e** `client/backend/data/*.db` juntos e cadastre novamente.
- **Último recurso em uma etapa:** mostre a demo guiada `pytest -s tests/test_demo_pilares.py` e os **96 testes automatizados passando** (`70` cliente + `19` servidor + `7` frontend), que cobrem todos os fluxos e ataques.
