# 📋 Shed - Roadmap de Segurança e Lista de Tarefas

Este arquivo registra os controles existentes e o backlog necessário para elevar a segurança do **Shed**. Os itens existentes são capacidades parciais, não uma certificação nem garantia de segurança.

---

## 📊 Estado do Projeto

Há controles importantes implementados, mas a aplicação ainda **não deve ser considerada pronta para produção**. A presença de E2EE não substitui controles de configuração, autorização, disponibilidade, proteção de dados locais, gestão de chaves e operação segura. Itens sem marcação permanecem pendentes; itens marcados `[x]` representam controles implementados, sujeitos à verificação de testes e documentação de implantação.

---

## 🟢 1. Controles já presentes (base parcial, não conclusão de segurança)

### Criptografia & Segurança Central (`client/backend/src/backend/`)
- [x] **Split-Key Password Derivation (`crypto.py`, `storage.py`, `local_auth.py`)**:
  - A senha passa por **Argon2id** (64 MiB, 3 iterações, 4 lanes) com sal aleatório de 16 bytes por usuário e depois é dividida via `HKDF-SHA256` em `local_storage_key` e `relay_login_secret`; a senha mestre não é enviada ao relé.
- [x] **ECDHManager & IdentityKeyManager (`crypto.py`, `session.py`, `relay_client.py`)**:
  - Chaves de identidade permanentes `ECDSA` e chaves efêmeras de sessão `ECDH` na curva NIST `SECP384R1`.
  - Assinatura ECDSA-SHA256 obrigatória em todo handshake; handshakes sem chave de identidade ou sem assinatura válida são rejeitados.
- [x] **SerpentProtocol (`serpent_enc.py`, `key_rotations.py`, `session.py`)**:
  - Derivação de chaves separadas (`enc_key` e `mac_key` de 256 bits) por época e por direção (`remetente->destinatário`) via `HKDF-SHA256`.
  - Cifragem simétrica Serpent em modo CBC com IV aleatório de 16 bytes e autenticação `HMAC-SHA256` sobre `AAD (SKR1+época) + IV + cifra` (*Encrypt-then-MAC*) verificada em tempo constante antes de decifrar.
- [x] **Safety Number (`session.py`)**:
  - Gera 6 blocos de 5 dígitos a partir das chaves públicas permanentes de identidade para comparação manual fora de banda; TOFU bloqueia automaticamente a substituição de uma identidade já fixada.

- [x] **Forward secrecy por sessão (`session.py`, `storage.py`, `local_auth.py`)**:
  - A chave privada efêmera ECDH é descartada após a derivação; a chave de sessão fica apenas em memória e registros legados de sessão são removidos do SQLite.
- [x] **Proteção contra *Replay Attack* (`session.py`)**:
  - Cada mensagem carrega, dentro do payload autenticado (HMAC), `seq` (contador crescente por direção), `ts` (timestamp) e `sid` (identificador do remetente, que barra mensagens refletidas).
  - O receptor usa janela deslizante de 64 sequências, rejeita duplicatas e mensagens antigas fora da janela; o estado anti-replay é mantido em memória e reiniciado com uma nova sessão.

### Servidor Relé Central (`server/src/server/`)
- [x] **Autenticação Argon2 + JWT (`auth.py`, `__init__.py`)**:
  - Endpoints `/auth/register`, `/auth/login` e `/auth/token` compatíveis com JSON e formulário OAuth2 do Swagger UI.
  - Validação obrigatória de token JWT no WebSocket `/ws/{username}`, priorizando o cabeçalho `Authorization: Bearer` (o cliente já envia via cabeçalho; `?token=` permanece apenas como fallback legado até a conclusão do item de transporte seguro).
- [x] **Grafo de Amizades, Roteamento *Friends-Only* e Fila Offline (`database.py`)**:
  - Busca de usuários (`/users/search`), consulta de chave pública (`/users/{username}/identity-key`) e gestão completa de amigos (`request`, `accept`, `reject`, `DELETE`, `GET /friends`).
  - Bloqueio de pacotes entre não-amigos e armazenamento *Store-and-Forward* (`offline_messages`) para destinatários desconectados.
- [x] **Auditoria Visual do Relé (`server/src/server/audit.py`)**:
  - `RelayAuditor` exibe eventos de conexão, handshakes e envelopes sem registrar senhas, hashes, JWTs nem texto claro. A rota `/audit-log` exige autenticação JWT, mas ainda retorna o histórico global para qualquer usuário autenticado (sem restrição por papel/admin); logs não são, por si só, prova de segurança *Zero-Knowledge*.

### Cliente Local & Frontend Base (`client/`)
- [x] **Arquitetura Modular e Limpa (`client/backend/src/backend/`)**:
  - Separação clara em `api.py`, `routes.py`, `local_auth.py`, `relay_client.py`, `state.py`, `storage.py` e `audit.py`.
  - Adicionadas rotas proxy completas para amigos (`POST /friends/request/{contato}`, `POST /friends/accept/{contato}`, `POST /friends/reject/{contato}`, `DELETE /friends/{contato}`, `GET /friends`).
  - Resposta enxuta em `POST /chat/send/{contato}` (`{"status": "Mensagem cifrada e enviada."}`) para facilitar o consumo pelo Frontend.
- [x] **Correção do `securityService.js` (`client/frontend/src/services/securityService.js`)**:
  - Corrigida a função `buscarSafetyNumber(contato)` e exportada no `index.js`.
- [x] **Interface React de autenticação, amizades e chat**:
  - Implementados login/registro, busca de usuários, convites, lista de amigos, conversas e modal de Safety Number.
  - Adicionados estados "Pendente" e "Amigos" no botão de adicionar amizade.
  - Adicionada barra de scroll estilizada para conversas com muitas mensagens.
- [x] **Script de Inicialização (`start-dev.ps1`) e Testes Automatizados**:
  - Há testes pytest para servidor e cliente local, incluindo comunicação ponta a ponta, e testes Vitest para login e experiência de confiança do frontend. A cobertura de segurança ainda precisa ser ampliada conforme o backlog abaixo.

---

## 🟡 2. DOING (Em Andamento)

- Nenhuma tarefa em andamento no momento.

---

## 🔴 3. TO-DO — Pilares de Segurança da Informação
Cada item indica o pilar atendido e um teste de aceite curto, que pode virar evidência no relatório.

## P0: Essenciais (rápidos e muito visíveis)

- [x] **Segredo JWT sem valor padrão** (Autenticidade, Confidencialidade)
  - Ler o segredo de variável de ambiente; recusar iniciar se ausente ou igual ao valor de desenvolvimento.
  - Aceite: subir o servidor sem o segredo falha com erro claro.
- [x] **Senha com KDF forte** (Confidencialidade)
  - Trocar HKDF por Argon2id (ou scrypt/PBKDF2 com custo alto), com sal aleatório por usuário.
  - Aceite: dois usuários com a mesma senha geram hashes diferentes; verificação correta aceita, errada rejeita.
- [x] **Autenticação real na API local e nas rotas de auditoria** (Autenticidade, Confidencialidade)
  - Validar o bearer token e vinculá-lo ao usuário; sem token, 401; token de outro usuário, 403.
  - Aceite: teste chamando cada rota como anônimo e como outro usuário.
- [x] **CORS restrito** (Integridade)
  - Permitir só a origem exata da aplicação; revisar `allow_credentials`.
  - Aceite: requisição com `Origin` estranha não recebe cabeçalhos CORS.
- [x] **Sem segredos nos logs** (Confidencialidade)
  - Não registrar senha, hash, chaves, tokens nem texto claro das mensagens; auditoria só com evento e metadado.
  - Aceite: rodar um fluxo completo (registro, login, mensagem) e buscar nos logs por senha, chave e texto da mensagem: nada encontrado.
- [x] **Rate limit em login e registro** (Disponibilidade)
  - Limitar tentativas por IP/usuário; mesma resposta de falha para conta inexistente e senha errada.
  - Aceite: N tentativas seguidas resultam em 429; as mensagens de erro são idênticas nos dois casos.

## P1: Protocolo criptográfico (núcleo do trabalho)

- [x] **Handshake ECDH autenticado com ECDSA** (Autenticidade)
  - Chaves ECDH efêmeras assinadas pela chave de identidade; recusar handshake sem assinatura válida.
  - Aceite: handshake sem assinatura ou com assinatura inválida é recusado; simular MITM e verificar que falha.
- [x] **Encrypt-then-MAC correto** (Confidencialidade, Integridade)
  - Serpent-CBC (ou CTR) + HMAC sobre IV + cabeçalho + texto cifrado; chaves de cifra e de MAC independentes (via HKDF), uma por direção; comparação do MAC em tempo constante; IV aleatório por mensagem.
  - Aceite: alterar um bit do texto cifrado, do IV ou do cabeçalho faz a mensagem ser rejeitada antes de decifrar.
- [x] **Proteção contra replay** (Integridade)
  - Contador ou ID de mensagem dentro do conteúdo autenticado; rejeitar repetidos e fora de ordem conforme a política escolhida.
  - Aceite: reenviar uma mensagem capturada é rejeitado.
- [x] **Safety Number estável** (Autenticidade)
  - Derivado das chaves de identidade permanentes, não das efêmeras; alerta de TOFU quando a identidade muda, sem aceitar a troca automaticamente.
  - Aceite: o número se mantém entre sessões legítimas e muda se a identidade do contato mudar.
- [x] **Forward secrecy por sessão** (Confidencialidade)
  - Descartar as chaves efêmeras do ECDH após derivar a chave de sessão; não persistir a chave de sessão.
  - Aceite: após encerrar a sessão, não existe chave em disco capaz de decifrar o tráfego antigo.
- [x] **Não repúdio: decidir e declarar** (Não repúdio)
  - **Decisão adotada (Opção B):** fora do escopo desta POC — HMAC-SHA256 com chave compartilhada autentica o canal entre os participantes, mas não prova autoria para terceiros (pois ambos conhecem a chave de sessão). Declarado explicitamente como limitação.

## P1: Disponibilidade

- [x] **Limites de tamanho e formato** (Disponibilidade)
  - Corpos HTTP até 256 KiB, mensagens WebSocket até 64 KiB, envelopes até 32 KiB e usernames ASCII de 3 a 32 caracteres; texto de chat limitado a 2500 bytes UTF-8.
  - Aceite: payload acima do limite é recusado sem derrubar o servidor.
- [x] **Fila offline limitada** (Disponibilidade, Integridade)
  - TTL de 24 horas, limite de 50 mensagens por destinatário e recusa de novas mensagens quando a fila estiver cheia; só apagar após confirmação de entrega (ACK).
  - Aceite: fila cheia recusa ou descarta conforme a política; mensagem expirada some; sem ACK, a mensagem permanece.
- [ ] **Transporte e execução seguros** (Confidencialidade, Disponibilidade)
  - TLS/WSS no relé (URLs no cliente ainda fixas em `http://`/`ws://`); remover o fallback `?token=` na query string do WebSocket (o cliente já envia `Authorization: Bearer` e o relé já o prioriza); sem `--reload` nem documentação pública (`/docs`, `/redoc`, `/openapi.json`) fora de desenvolvimento; manter API local só em loopback (`127.0.0.1`).
  - Aceite: conexão sem TLS é recusada em modo de produção; WebSocket rejeita token na query string e autentica apenas por cabeçalho ou primeira mensagem.

## P2: Só se sobrar tempo

- [ ] Cifrar o histórico local e o SQLite em repouso.
- [ ] Revogação e expiração de tokens (`jti`, logout invalida).
- [ ] Constraints e transações atômicas no SQLite.
- [ ] Testes de propriedade ou fuzz no parser de envelopes.

## Testes mínimos (um por pilar)

| Pilar | Teste |
|---|---|
| Confidencialidade | Logs sem segredos; tráfego do relé ilegível sem a chave |
| Integridade | Bit alterado rejeitado; replay rejeitado |
| Autenticidade | Handshake sem assinatura recusado; rota sem token retorna 401 |
| Disponibilidade | Payload gigante recusado; rate limit retorna 429 |
| Não repúdio | Decisão documentada (ou assinatura inválida rejeitada) |

## Para o relatório: fora do escopo e limitações

**Trabalhos futuros** (não implementar):
- resposta a incidentes e canal de reporte de vulnerabilidades
- SBOM, análise de dependências e CI completo
- políticas de privacidade, exportação e exclusão de conta
- backups cifrados com testes de restauração
- MFA/passkeys e recuperação de conta
- ratchet completo (forward secrecy por mensagem)

**Limitações a declarar explicitamente:**
- O protocolo é customizado e não passou por auditoria criptográfica independente.
- Serpent-CBC/CTR + HMAC foi escolha do trabalho; em produção seria preferível um AEAD padrão.
- Forward secrecy é por sessão, não por mensagem.
- O relé ainda enxerga metadados (grafo social, horários, IPs).