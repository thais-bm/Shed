# 🔐 Como o Shed funciona por dentro

Guia para **entender e explicar** todo o processo criptográfico do Shed: da senha do usuário até o pacote cifrado que atravessa o relé. Leia na ordem: cada seção usa conceitos da anterior.

> Notação usada: `‖` = concatenação de bytes · `⊕` = XOR · `H(x)` = SHA-256 de `x` · `d` = chave privada · `Q` = chave pública · `G` = ponto base da curva.

## Sumário
1. [Visão geral: quem guarda o quê](#1-visão-geral-quem-guarda-o-quê)
2. [Ferramentas matemáticas](#2-ferramentas-matemáticas)
   - [2.1 Hash SHA-256](#21-hash-sha-256)
   - [2.2 HMAC-SHA256](#22-hmac-sha256)
   - [2.3 HKDF](#23-hkdf-derivação-de-chaves)
   - [2.4 Curva elíptica SECP384R1](#24-curva-elíptica-secp384r1-nist-p-384)
   - [2.5 ECDH](#25-ecdh-acordo-de-chaves)
   - [2.6 ECDSA](#26-ecdsa-assinatura-digital)
   - [2.7 Serpent e o modo CBC](#27-serpent-e-o-modo-cbc)
   - [2.8 Encrypt-then-MAC](#28-encrypt-then-mac)
3. [A sequência completa, passo a passo](#3-a-sequência-completa-passo-a-passo)
   - [Etapa A – Cadastro](#etapa-a--cadastro-split-key-e-identidade)
   - [Etapa B – Amizade](#etapa-b--amizade)
   - [Etapa C – Handshake](#etapa-c--handshake-ecdh-assinado-com-ecdsa)
   - [Etapa D – Safety Number](#etapa-d--safety-number)
   - [Etapa E – Envio de uma mensagem](#etapa-e--envio-de-uma-mensagem)
   - [Etapa F – Recebimento](#etapa-f--recebimento-de-uma-mensagem)
   - [Etapa G – Mensagem offline](#etapa-g--mensagem-offline-store-and-forward)
   - [Etapa H – Encerrar e reiniciar a sessão](#etapa-h--encerrar-e-reiniciar-a-sessao)
4. [Anatomia do pacote que passa pelo relé](#4-anatomia-do-pacote-que-passa-pelo-relé)
5. [Quem consegue ver o quê](#5-quem-consegue-ver-o-quê)
6. [Ataques e defesas](#6-ataques-e-defesas)
7. [Onde está cada coisa no código](#7-onde-está-cada-coisa-no-código)
8. [Limitações honestas](#8-limitações-honestas)
9. [Perguntas e respostas para a apresentação](#9-perguntas-e-respostas-para-a-apresentação)

---

## 1. Visão geral: quem guarda o quê

```mermaid
flowchart LR
    subgraph U1["Máquina da Alice"]
        F1["Frontend React"] -->|HTTP| A1["API Local<br/>(chaves, cifra, SQLite)"]
    end
    subgraph R["Servidor Relé"]
        RL["Contas (hash Argon2)<br/>Chaves PÚBLICAS<br/>Amizades<br/>Fila offline (pacotes cifrados)"]
    end
    subgraph U2["Máquina do Bob"]
        F2["Frontend React"] -->|HTTP| A2["API Local<br/>(chaves, cifra, SQLite)"]
    end
    A1 <-->|"WebSocket + HTTP<br/>só chaves públicas e pacotes cifrados"| RL
    A2 <-->|"WebSocket + HTTP<br/>só chaves públicas e pacotes cifrados"| RL
```

**Regra de ouro:** as chaves de sessão e o texto em claro só ficam acessíveis na API Local de cada usuário; o histórico local é cifrado e autenticado com uma chave derivada da `local_storage_key`. O relé só enxerga chaves públicas, assinaturas, hashes, metadados e pacotes cifrados.

### Todas as chaves do sistema

| Chave | Algoritmo | Tamanho | Onde nasce | Onde fica | O relé vê? |
|---|---|---|---|---|---|
| `local_storage_key` | Argon2id (sal aleatório 16 B) + HKDF-SHA256 | 256 bits | API Local (login/cadastro) | Só na **memória** | ❌ Nunca |
| `relay_login_secret` | Argon2id (sal aleatório 16 B) + HKDF-SHA256 | 256 bits | API Local | Enviada ao relé; lá fica só o **hash Argon2id** | ⚠️ Só no login (e só o hash fica guardado) |
| Identidade privada | ECDSA SECP384R1 | 384 bits | API Local (cadastro) | SQLite local, **cifrada** com `local_storage_key` | ❌ Nunca |
| Identidade pública | ECDSA SECP384R1 | 384 bits | API Local | SQLite local + **relé** | ✅ Sim (é pública) |
| Efêmera privada | ECDH SECP384R1 | 384 bits | API Local (a cada handshake) | Memória; descartada após derivar a chave de sessão | ❌ Nunca |
| Efêmera pública | ECDH SECP384R1 | 384 bits | API Local | Trafega no handshake (assinada) | ✅ Sim (é pública) |
| Chave de sessão | HKDF-SHA256 do segredo ECDH | 256 bits | **Calculada** nos dois lados | Só na memória; descartada ao encerrar a sessão | ❌ Nunca |
| `epoch_key` | HKDF-SHA256 da chave de sessão (por época e direção) | 256 bits | Calculada nos dois lados | Memória | ❌ Nunca |
| `enc_key` | HKDF-SHA256 da `epoch_key` | 256 bits | Calculada nos dois lados | Memória | ❌ Nunca |
| `mac_key` | HKDF-SHA256 da `epoch_key` | 256 bits | Calculada nos dois lados | Memória | ❌ Nunca |

---

## 2. Ferramentas matemáticas

### 2.1 Hash SHA-256
Função que transforma qualquer dado numa "impressão digital" de **32 bytes (256 bits)**.
- **Determinística:** mesma entrada, mesma saída.
- **Unidirecional:** não dá para recuperar a entrada a partir da saída.
- **Efeito avalanche:** mudar **1 bit** da entrada muda cerca de metade dos bits da saída.
- **Resistente a colisões:** é inviável achar duas entradas diferentes com o mesmo hash.

No Shed, o SHA-256 está dentro do HMAC, do HKDF, do ECDSA, do Safety Number e dos *fingerprints* dos logs.

> **Fingerprint** nos logs = primeiros 8 bytes de `SHA-256(chave)`, em hexadecimal agrupado (ex.: `A1B2 C3D4 E5F6 0718`). Permite comparar chaves entre terminais sem expor a chave.

### 2.2 HMAC-SHA256
**Para que serve:** provar que uma mensagem **não foi alterada** (integridade) e que **foi criada por quem conhece a chave secreta** (autenticidade). Um hash comum não serve, porque qualquer um pode recalcular um hash; no HMAC é preciso a chave.

**Definição (RFC 2104):**

$$\text{HMAC}(K, m) = H\Big( (K' \oplus \text{opad}) \;\|\; H\big( (K' \oplus \text{ipad}) \;\|\; m \big) \Big)$$

- `K'` = a chave preenchida com zeros até o tamanho do bloco do SHA-256 (**64 bytes**). Se a chave for maior que 64 bytes, ela é "hasheada" antes.
- `ipad` = o byte `0x36` repetido 64 vezes; `opad` = o byte `0x5c` repetido 64 vezes.
- Resultado: **32 bytes**.

**Passo a passo:**
1. Preencha a chave até 64 bytes (`K'`).
2. Calcule `K' ⊕ ipad` e concatene com a mensagem `m`; faça o SHA-256 disso → hash **interno**.
3. Calcule `K' ⊕ opad`, concatene com o hash interno e faça o SHA-256 → **HMAC final**.

**Por que duas camadas?** Um SHA-256 simples do tipo `H(K ‖ m)` sofre *length extension attack* (o atacante estende a mensagem sem conhecer `K`). A estrutura aninhada do HMAC elimina esse problema.

**Verificação:** o receptor recalcula o HMAC com a mesma chave e compara com o recebido, usando **comparação em tempo constante** (para não vazar informação pelo tempo de resposta). No Shed isso é feito por `hmac.HMAC(...).verify(...)` da biblioteca `cryptography`. Se qualquer bit do pacote for alterado, os HMACs são completamente diferentes e a mensagem é descartada.

**Exemplo mental:** Alice e Bob compartilham a `mac_key`. Alice envia `pacote` e `HMAC(mac_key, pacote)`. Um atacante que altera 1 bit do `pacote` não consegue gerar o HMAC correto, porque não tem a `mac_key`.

### 2.3 HKDF (derivação de chaves)
**Para que serve:** transformar um segredo (senha, ou o segredo bruto do ECDH) em **chaves criptográficas fortes e independentes**. O segredo do ECDH tem estrutura matemática (é uma coordenada de um ponto), então não deve ser usado direto como chave.

**Duas fases (RFC 5869), ambas baseadas em HMAC-SHA256:**
1. **Extract:** `PRK = HMAC(salt, IKM)` concentra a "aleatoriedade" do segredo de entrada (`IKM`) numa chave de 32 bytes. Se `salt=None`, usa-se uma sequência de zeros.
2. **Expand:** gera quantos bytes forem necessários:

$$T(i) = \text{HMAC}\big(PRK,\; T(i-1) \,\|\, \text{info} \,\|\, i\big),\qquad \text{saída} = T(1)\,\|\,T(2)\,\|\cdots$$

O parâmetro `info` é um **rótulo de contexto**: chaves derivadas com `info` diferentes são independentes entre si.

**Os usos do HKDF no Shed:**

| Uso | `salt` | `info` | Saída | Resultado |
|---|---|---|---|---|
| Split-Key (após Argon2id) | `kdf_salt` (16 B aleatórios por usuário) | `shed-local-storage-key` / `shed-relay-login-secret` | 32 B + 32 B | `local_storage_key` e `relay_login_secret` |
| Chave de sessão | nenhum | `shed-session-key` | 32 bytes | Chave de sessão |
| Rotação por época e direção | `época` (8 B big-endian) | `serpent-key-rotation-v1:<remetente>-><destinatário>` | 32 bytes | `epoch_key` direcional |
| Chaves filhas | nenhum | `shed-enc-mac` | 64 bytes | 32 B → `enc_key`, 32 B → `mac_key` |

> 💡 O HKDF é **rápido de propósito**: ele serve para derivar e separar chaves independentes, mas não protege senhas sozinho contra força bruta offline. Por isso, no Shed, a senha passa **primeiro** por **Argon2id** no cliente (64 MiB, 3 iterações, 4 lanes, sal aleatório de 16 B por conta, com `username` como dado associado) antes de ser dividida pelo HKDF — e o relé ainda aplica **Argon2id** ao `relay_login_secret` recebido.

### 2.4 Curva elíptica SECP384R1 (NIST P-384)

#### A equação
Uma curva elíptica sobre um corpo finito é o conjunto dos pontos `(x, y)` que satisfazem:

$$y^2 \equiv x^3 + a\,x + b \pmod p$$

Para a **SECP384R1** (também chamada **NIST P-384**):

| Parâmetro | Valor |
|---|---|
| Primo `p` | $2^{384} - 2^{128} - 2^{96} + 2^{32} - 1$ |
| `a` | $-3$ (isto é, `p − 3`) |
| `b` | `b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef` (hex) |
| Ponto base `G` | Um ponto fixo e público da curva (coordenadas definidas no padrão NIST) |
| Ordem `n` | Quantidade de múltiplos distintos de `G`; um número primo de **384 bits** |

Como a curva é sobre um corpo finito (mod `p`), os pontos formam uma "nuvem" discreta, não uma curva contínua como as figuras de livros. Mas as **regras algébricas** são as mesmas.

#### A operação de grupo (soma de pontos)
Dados dois pontos `P` e `Q` da curva, define-se `P + Q` (geometricamente: a reta por `P` e `Q` cruza a curva num terceiro ponto; reflete-se no eixo x). Algebricamente, para `P = (x₁, y₁)` e `Q = (x₂, y₂)`:

- Se `P ≠ Q`: inclinação $\lambda = \dfrac{y_2 - y_1}{x_2 - x_1} \bmod p$
- Se `P = Q` (dobrar): $\lambda = \dfrac{3x_1^2 + a}{2y_1} \bmod p$
- Resultado: $x_3 = \lambda^2 - x_1 - x_2$ e $y_3 = \lambda\,(x_1 - x_3) - y_1$ (tudo mod `p`).

#### Multiplicação escalar e o problema difícil
Somar `P` a si mesmo `k` vezes dá `k·P`. Isso é **fácil de calcular** (algoritmo "dobra e soma", poucas centenas de operações para `k` de 384 bits), mas **inviável de inverter**: dado `Q = k·G`, descobrir `k` é o **problema do logaritmo discreto em curvas elípticas (ECDLP)**. Para P-384, o melhor ataque conhecido exige cerca de $2^{192}$ operações: fora do alcance de qualquer computador clássico.

> **Chave privada** = um número inteiro aleatório `d` entre `1` e `n − 1`.
> **Chave pública** = o ponto `Q = d·G`.
> Todo o ECDH e o ECDSA se apoiam nessa assimetria: de `d` se chega a `Q` facilmente; de `Q` a `d`, não.

#### 🧮 Exemplo de brinquedo (para os slides)
Curva pequena: $y^2 = x^3 + 2x + 2 \pmod{17}$, ponto base $G = (5, 1)$, ordem **19**. Os múltiplos de `G` são:

| k | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
|---|---|---|---|---|---|---|---|---|---|
| k·G | (5,1) | (6,3) | (10,6) | (3,1) | (9,16) | (16,13) | (0,6) | (13,7) | (7,6) |

Conferindo `2G`: inclinação $\lambda = \frac{3\cdot 5^2 + 2}{2\cdot 1} = \frac{77}{2} \equiv 13 \pmod{17}$; então $x_3 = 13^2 - 2\cdot5 = 159 \equiv 6$ e $y_3 = 13\,(5-6) - 1 = -14 \equiv 3$ → `2G = (6, 3)` ✅.

### 2.5 ECDH (acordo de chaves)

**Objetivo:** Alice e Bob chegarem ao **mesmo segredo** trocando apenas informação **pública**, mesmo com alguém ouvindo tudo.

**Protocolo:**
1. Alice escolhe `a` (secreto) e calcula `A = a·G` (público).
2. Bob escolhe `b` (secreto) e calcula `B = b·G` (público).
3. Trocam `A` e `B` pela rede (o atacante vê os dois).
4. Alice calcula `S = a·B = a·(b·G)`.
5. Bob calcula `S = b·A = b·(a·G)`.
6. Como a multiplicação é comutativa: **`a·b·G` é o mesmo ponto** nos dois lados.

O atacante conhece `G`, `A` e `B`, mas para obter `a·b·G` precisaria resolver o ECDLP (descobrir `a` ou `b`).

**🧮 Com a curva de brinquedo:** Alice escolhe `a = 3` → `A = 3G = (10, 6)`. Bob escolhe `b = 7` → `B = 7G = (0, 6)`.
- Alice calcula `3·B = 3·7G = 21G`. Como a ordem é 19, `21G = 2G = (6, 3)`.
- Bob calcula `7·A = 7·3G = 21G = (6, 3)`. ✅ **Mesmo segredo**, sem ter sido transmitido.

**No Shed:**
- A curva é a SECP384R1.
- O segredo bruto é a **coordenada x** do ponto `a·b·G`: **48 bytes** (é o "Tamanho: 48 bytes" que aparece no log).
- Esse valor **não** é usado direto como chave: passa por HKDF-SHA256 (`info = shed-session-key`) e gera a **chave de sessão de 256 bits**.
- As chaves são **efêmeras**: um par novo por handshake. Por isso a chave de sessão não depende das chaves de identidade permanentes.

**O ponto fraco do ECDH puro:** ele **não autentica**. Se Mallory interceptar e trocar `A` e `B` por chaves dela, Alice e Bob acordam chaves com **Mallory**, não entre si (ataque MitM). A cura é assinar as chaves efêmeras com ECDSA (próxima seção).

### 2.6 ECDSA (assinatura digital)

**Objetivo:** provar que uma mensagem veio de quem tem a **chave privada de identidade** `d`, verificável por qualquer um que tenha a **pública** `Q`.

**Assinar** a mensagem `m` com `d`:
1. Calcule `z = H(m)` (SHA-256 da mensagem).
2. Escolha um número aleatório `k` (**nonce**, único por assinatura) e calcule o ponto `k·G = (x₁, y₁)`.
3. `r = x₁ mod n`.
4. `s = k⁻¹ · (z + r·d) mod n`.
5. A assinatura é o par `(r, s)`, serializado em DER (~102 bytes no P-384, como visto nos logs).

**Verificar** com `Q`:
1. `z = H(m)`.
2. `u₁ = z · s⁻¹ mod n` e `u₂ = r · s⁻¹ mod n`.
3. Calcule `u₁·G + u₂·Q = (x₁, y₁)`.
4. A assinatura é válida se `x₁ mod n = r`.

Funciona porque `u₁·G + u₂·Q = (u₁ + u₂·d)·G = k·G`. Quem não conhece `d` não consegue produzir um `(r, s)` válido.

> ⚠️ O nonce `k` **nunca** pode se repetir nem ser previsível; senão a chave privada vaza. A biblioteca `cryptography` gera `k` corretamente, nós não implementamos isso à mão.

**No Shed, o que é assinado?** A **chave pública efêmera ECDH** (em PEM). Quem recebe verifica a assinatura com a **chave de identidade pública** do remetente. Assim, um intermediário não consegue trocar a chave efêmera sem que a verificação falhe.

### 2.7 Serpent e o modo CBC

#### O Serpent
Cifra de **bloco** simétrica projetada por Ross Anderson, Eli Biham e Lars Knudsen, **finalista do concurso AES** (o vencedor foi o Rijndael).
- **Bloco:** 128 bits (16 bytes). **Chave:** 128, 192 ou 256 bits (no Shed: **256**).
- **32 rodadas** (margem de segurança bem conservadora).
- É uma **rede de substituição-permutação (SPN)**: em cada rodada, (1) mistura-se com a **chave da rodada** (XOR), (2) aplicam-se **S-boxes** (substituições não lineares de 4 bits para 4 bits, são 8 S-boxes diferentes) em paralelo sobre o bloco e (3) aplica-se uma **transformação linear** que espalha os bits (difusão). A última rodada troca a transformação linear por mais um XOR de chave.
- A chave de 256 bits é expandida em **33 chaves de rodada** de 128 bits.

#### O modo CBC (Cipher Block Chaining)
Uma cifra de bloco só cifra **um bloco de 16 bytes**. Para mensagens maiores, precisamos de um **modo de operação**. No CBC, cada bloco de texto claro é combinado (XOR) com o bloco cifrado **anterior** antes de ser cifrado:

$$C_0 = \text{IV},\qquad C_i = E_K\big(P_i \oplus C_{i-1}\big)$$

Decifrar é o inverso: $P_i = D_K(C_i) \oplus C_{i-1}$.

- **IV (vetor de inicialização):** 16 bytes **aleatórios**, novos a cada mensagem, enviados em claro no começo do pacote. Garante que a mesma mensagem, cifrada duas vezes, gere resultados diferentes.
- **Encadeamento:** blocos iguais no texto claro viram blocos diferentes na cifra (diferente do modo ECB, que vazaria padrões).
- **Preenchimento (padding):** o texto precisa ter tamanho múltiplo de 16 bytes; a biblioteca completa o último bloco. (Exemplo real dos logs: texto + cabeçalho de **73 bytes** → **80 bytes** de cifra.)
- ⚠️ **O CBC não autentica.** Alterar um bit de `Cᵢ` corrompe `Pᵢ` de forma previsível e bagunça `Pᵢ₊₁`; sem outra proteção, o atacante poderia manipular o texto. Daí o HMAC.

### 2.8 Encrypt-then-MAC

Há três formas de combinar cifragem e autenticação:

| Ordem | Como funciona | Problema |
|---|---|---|
| MAC-then-Encrypt | calcula o MAC do texto claro e cifra tudo | o receptor precisa **decifrar antes** de verificar, o que abre brechas (*padding oracle*) |
| Encrypt-and-MAC | cifra o texto e calcula o MAC do texto claro, em paralelo | o MAC do texto claro pode vazar informação |
| **Encrypt-then-MAC** ✅ | **cifra** e depois calcula o MAC do **texto cifrado** | nenhuma — é a ordem recomendada |

**Por que ela é a melhor:** o receptor **verifica o HMAC antes de tocar na cifra**. Um pacote adulterado é descartado sem rodar nenhuma decifragem. Com isso, o atacante não consegue usar mensagens maliciosas para "sondar" o comportamento da decifragem.

**No Shed:**
```
(1) aad     = "SKR1" (4 B) ‖ época (8 B big-endian)             → 12 bytes
(2) cifra   = Serpent-CBC(enc_key, IV, texto_com_cabeçalho)     → IV ‖ cifra
(3) mac     = HMAC-SHA256(mac_key, aad ‖ IV ‖ cifra)            → 32 bytes
(4) pacote  = aad ‖ IV ‖ cifra ‖ mac
```
E na recepção: (1) separar o cabeçalho `SKR1+época` (12 B) e derivar `enc_key`/`mac_key` para aquela época e direção; (2) separar os últimos 32 bytes (MAC); (3) recalcular o HMAC sobre `aad ‖ IV ‖ cifra` e **comparar em tempo constante**; (4) só então decifrar.

Chaves distintas por finalidade (`enc_key` e `mac_key`), por **época de rotação** e por **direção** (`Alice→Bob ≠ Bob→Alice`) evitam reuso de chave e barram reflexão já no HMAC.

---

## 3. A sequência completa, passo a passo

### Etapa A – Cadastro (Split-Key e identidade)

```mermaid
sequenceDiagram
    autonumber
    actor U as Usuário (Alice)
    participant API as API Local (Alice)
    participant DB as SQLite local
    participant R as Relé
    U->>API: usuário + senha (só em memória)
    API->>API: gera kdf_salt (16 B) → Argon2id(senha, kdf_salt) → HKDF
    Note over API: 32 B → local_storage_key (nunca sai)<br/>32 B → relay_login_secret
    API->>API: gera par ECDSA SECP384R1 (identidade)
    API->>API: cifra a chave PRIVADA com local_storage_key
    API->>R: usuário + relay_login_secret + chave PÚBLICA de identidade
    R->>R: Argon2id(relay_login_secret) → guarda só o hash
    R-->>API: token JWT
    API->>DB: salva identidade (privada cifrada + pública + kdf_salt)
    API->>API: abre o WebSocket com o relé (Authorization: Bearer JWT)
```

**O que o relé guarda:** nome de usuário, hash Argon2id do `relay_login_secret` e a chave pública de identidade. **Nunca** a senha nem a `local_storage_key`.

**Login:** carrega o `kdf_salt` salvo no SQLite local, repete a derivação `Argon2id + HKDF`, desbloqueia a chave privada do SQLite com a `local_storage_key` (se a senha estiver errada, a chave não abre e o login local falha com `401`) e autentica no relé com o `relay_login_secret`.

### Etapa B – Amizade
Alice busca `bob` e envia um pedido. O relé guarda o estado `PENDING`; quando Bob aceita, vira `ACCEPTED`. **O relé só roteia mensagens entre amigos aceitos.** Nesta etapa não há criptografia de mensagens, apenas autorização (token JWT).

### Etapa C – Handshake (ECDH assinado com ECDSA)

```mermaid
sequenceDiagram
    autonumber
    participant A as API Alice
    participant R as Relé
    participant B as API Bob
    A->>A: gera par ECDH efêmero, nonce aleatório e timestamp
    A->>A: assina tipo‖from‖to‖A‖nonce‖timestamp com a identidade ECDSA
    A->>R: KEY_EXCHANGE_INIT {A, nonce, timestamp, assinatura}
    R->>B: repassa (só viu dados públicos assinados)
    B->>R: GET /users/alice/identity-key
    R-->>B: identidade pública da Alice
    B->>B: TOFU autenticado: fixa/confere a identidade da Alice
    B->>B: valida assinatura, participantes, frescor e nonce anti-replay
    B->>B: gera par ECDH efêmero (b, B = b·G)
    B->>B: assina B‖nonce_B‖eco(nonce_A)‖timestamp
    B->>B: S = b·A → HKDF(transcript INIT+REPLY+identidades) → chave
    B->>B: KeyRotations (época + direção)  →  enc_key e mac_key
    B->>R: KEY_EXCHANGE_REPLY {B, nonce_B, eco(nonce_A), timestamp, assinatura}
    R->>A: repassa
    A->>R: GET /users/bob/identity-key
    R-->>A: identidade pública do Bob
    A->>A: TOFU autenticado + valida assinatura, frescor e eco(nonce_A)
    A->>A: deriva a mesma chave pelo transcript completo
    A->>A: KeyRotations (época + direção)  →  enc_key e mac_key
    A->>R: KEY_EXCHANGE_CONFIRM {HMAC do transcript, papel initiator}
    R->>B: repassa confirmação
    B->>B: valida HMAC e responde KEY_EXCHANGE_CONFIRM (papel responder)
    R->>A: repassa confirmação
    A->>A: valida HMAC; sessão só fica pronta após confirmação
    Note over A,B: A chave privada ECDH é descartada; a chave de sessão fica apenas em memória
```

**O que cada passo garante:**
- **Chaves efêmeras:** a sessão não depende da chave de identidade permanente.
- **Assinatura ECDSA:** vincula tipo, remetente, destinatário, chave efêmera, nonce e timestamp; o reply também ecoa o nonce do INIT.
- **Frescor e anti-replay:** handshakes com mais de cinco minutos ou nonce INIT já aceito são recusados; o nonce aceito fica autenticado no SQLite local.
- **Transcript e confirmação:** INIT, reply, assinaturas e identidades entram no HKDF; HMACs em dois sentidos confirmam que ambos derivaram a mesma chave antes de habilitar a sessão.
- **TOFU (*Trust On First Use*):** na primeira vez que vê a identidade de um contato, a API Local a **fixa** no SQLite. Nas próximas vezes, se a identidade for diferente, **bloqueia** com alerta de MitM.
- **Resultado:** os dois lados têm a **mesma chave de sessão**, calculada localmente. Ela nunca passou pela rede.

**Como provar no vídeo:** compare os **fingerprints** nos terminais: o da chave efêmera aparece igual no cliente e no relé; o da chave de sessão aparece igual nos dois clientes (e **não aparece** no relé).

### Etapa D – Safety Number
O TOFU confia no relé no **primeiro** contato (é o relé que entrega a identidade). Para fechar essa brecha, os usuários comparam um código **fora de banda** (telefone, pessoalmente). O envio fica bloqueado até essa comparação ser confirmada localmente.

**Como é calculado** (`SecureSession.get_safety_number`):
1. Pega as duas chaves públicas permanentes de identidade (a minha e a do par) e as **ordena** (para os dois lados chegarem ao mesmo resultado).
2. Calcula `SHA-256(identidade_menor ‖ identidade_maior)`.
3. Usa os primeiros 12 bytes: 6 pedaços de 2 bytes; cada pedaço, `mod 100000`, vira um bloco de **5 dígitos**.

Resultado: `54876 13361 45884 59668 58004 19796`. O número permanece igual entre sessões enquanto as identidades não mudarem. Uma identidade diferente altera o código; o TOFU bloqueia a troca automaticamente. Para re-confiar, a interface exige que o usuário compare o fingerprint da nova chave por um canal independente e confirme-o explicitamente; depois do novo handshake, o Safety Number também precisa ser confirmado novamente.

### Etapa E – Envio de uma mensagem

```mermaid
flowchart TD
    T["Texto: 'Olá Bob'"] --> W["1. Embrulha com cabeçalho anti-replay<br/>{seq, ts, sid, text}"]
    W --> K["2. Seleciona época atual e direção (Alice→Bob)<br/>→ deriva enc_key e mac_key + AAD (SKR1+época)"]
    K --> IV["3. Gera IV aleatório (16 B) e cifra Serpent-CBC<br/>→ IV ‖ cifra (múltiplo de 16 B)"]
    IV --> M["4. HMAC-SHA256 com mac_key<br/>sobre AAD ‖ IV ‖ cifra → 32 B"]
    M --> P["5. Pacote = AAD (12 B) ‖ IV (16 B) ‖ cifra ‖ HMAC (32 B)"]
    P --> H["6. Converte em hex e envia no envelope<br/>{type: CHAT_MESSAGE, from, to, payload}"]
    H --> R["Relé: roteia sem poder ler"]
```

**O cabeçalho anti-replay:** o texto vai embrulhado num JSON como `{"seq": 3, "ts": 1792789545, "sid": "e9606b8a10619d4f", "text": "Olá Bob"}`:
- `seq`: contador crescente **por direção**. O receptor mantém uma **janela deslizante de 64 sequências** (`ReplayWindow`), aceitando mensagens fora de ordem dentro da janela e rejeitando duplicatas ou sequências antigas fora da janela.
- `ts`: timestamp (rejeitado se estiver mais de 5 minutos no futuro). Mensagens antigas são aceitas por causa da fila offline.
- `sid`: identificador do remetente (primeiros 8 bytes do SHA-256 da chave efêmera dele). Impede que um pacote seja **refletido** de volta ao remetente (em conjunto com as chaves direcionais).
- Tudo isso fica **dentro** da cifra e do HMAC: o relé não pode ler nem forjar.

**Estado em memória:** os contadores e a janela anti-replay existem **somente em memória** e são reiniciados a cada nova sessão (em coerência com o *Forward Secrecy por sessão*).

### Etapa F – Recebimento de uma mensagem

```mermaid
flowchart TD
    P["Pacote recebido (hex → bytes)"] --> S["1. Separa AAD (SKR1+época, 12 B),<br/>IV ‖ cifra e HMAC (últimos 32 B)"]
    S --> V{"2. Deriva chaves da época/direção,<br/>recalcula HMAC sobre AAD‖IV‖cifra<br/>e compara (tempo constante)"}
    V -- "diferente" --> X1["❌ Descarta. Nada é decifrado.<br/>Log: FALHA DE INTEGRIDADE"]
    V -- "igual" --> D["3. Decifra Serpent-CBC com enc_key"]
    D --> J["4. Lê o cabeçalho {seq, ts, sid, text}"]
    J --> C{"5. sid é do meu par?<br/>seq válido na janela de 64?<br/>ts razoável?"}
    C -- "não" --> X2["❌ Descarta: replay / reflexão / ts inválido"]
    C -- "sim" --> OK["✅ Aceita: atualiza a janela,<br/>salva no histórico e mostra no chat"]
```

A ordem importa: **primeiro** a autenticidade (HMAC), **depois** a decifragem, **depois** as regras anti-replay.

### Etapa G – Mensagem offline (Store-and-Forward)
Se o destinatário está desconectado, o relé guarda o envelope JSON numa fila limitada (`offline_messages`): **TTL de 24 horas** e **máximo de 50 mensagens por destinatário** (novas mensagens são recusadas com erro `OFFLINE_QUEUE_FULL` se a fila estiver cheia). O payload de `CHAT_MESSAGE` já está cifrado ponta a ponta; o relé não cifra a fila separadamente, e remetente, destinatário, tipo e horário continuam visíveis. Ao reconectar, o relé entrega cada item em `OFFLINE_DELIVERY` e só o remove após receber `OFFLINE_ACK` do destinatário. O cliente persiste até 100 ciphertexts recebidos antes da conclusão do handshake; entregas inválidas ou não decifráveis são registradas numa quarentena limitada e confirmadas ao relé para evitar reentrega infinita. Mensagens de uma sessão encerrada não podem ser decifradas depois de um novo handshake.

### Etapa H – Encerrar e reiniciar a sessão
1. A chave privada efêmera ECDH é descartada imediatamente após derivar a chave de sessão.
2. A chave de sessão e os contadores anti-replay existem somente em memória; o SQLite não os persiste (tabelas legadas `established_sessions` são removidas com `VACUUM`).
3. Ao sair ou reiniciar o backend, as sessões terminam e é necessário um novo handshake. Mensagens antigas ainda pendentes no relé não podem ser decifradas pela nova sessão.

---

## 4. Anatomia do pacote que passa pelo relé

Exemplo real (mensagem de 73 bytes com cabeçalho anti-replay):

```
payload (hex) = 280 caracteres = 140 bytes

 ┌────────────────────┬────────────────┬──────────────────────────────┬──────────────────────────────┐
 │ AAD (SKR1 + época) │  IV            │  Cifra Serpent-CBC           │  HMAC-SHA256                 │
 │ 4 B + 8 B = 12 B   │  16 bytes      │  80 bytes (5 blocos de 16)   │  32 bytes                    │
 └────────────────────┴────────────────┴──────────────────────────────┴──────────────────────────────┘
   época de rotação     aleatório        cifra do JSON {seq,ts,sid,text}  HMAC(mac_key, AAD‖IV‖cifra)
```

- Tamanho total: `12 + 16 + N×16 + 32` bytes. Com 73 bytes de JSON interno, a cifra tem 80 bytes (padding até o próximo múltiplo de 16), totalizando 140 bytes.
- O relé só vê: **remetente, destinatário, tipo, época, tamanho** e esse bloco de bytes sem significado. Isso são **metadados** e o tamanho do pacote é o que ele consegue inferir.

O envelope JSON que o relé encaminha:
```json
{"type": "CHAT_MESSAGE", "from": "alice", "to": "bob", "payload": "534b5231...(280 hex)"}
```

---

## 5. Quem consegue ver o quê

| Informação | Alice | Bob | Relé | Atacante na rede |
|---|:-:|:-:|:-:|:-:|
| Senha da Alice | ✅ | ❌ | ❌ | ❌ |
| `local_storage_key` da Alice | ✅ (memória) | ❌ | ❌ | ❌ |
| `relay_login_secret` (só no login/cadastro) | ✅ | ❌ | ⚠️ (vê, guarda só o hash) | ⚠️ (se o canal HTTP não for protegido) |
| Chave privada de identidade da Alice | ✅ | ❌ | ❌ | ❌ |
| Chave pública de identidade da Alice | ✅ | ✅ | ✅ | ✅ |
| Chaves efêmeras **públicas** | ✅ | ✅ | ✅ | ✅ |
| Chave de sessão, `enc_key`, `mac_key` | ✅ | ✅ | ❌ | ❌ |
| Texto das mensagens | ✅ | ✅ | ❌ | ❌ |
| Quem fala com quem, quando, tamanho | ✅ | ✅ | ✅ | ⚠️ |

> ⚠️ **Sobre a rede nesta POC:** os canais HTTP/WebSocket com o relé rodam em `localhost`, **sem TLS**. Em um cenário real, usaríamos TLS para proteger o `relay_login_secret` e os metadados contra quem observa a rede. O conteúdo das mensagens continua protegido pelo E2EE de qualquer forma.

---

## 6. Ataques e defesas

| Ataque | O que o atacante faz | Defesa | Onde provar |
|---|---|---|---|
| **Relé curioso** | Lê os pacotes que passam | Cifra Serpent com chave que o relé não tem | Raio-X do relé: `Texto limpo: [ILEGÍVEL]` |
| **Vazamento do banco do relé** | Rouba `relay.db` | Só há hashes Argon2id e chaves públicas | Log de registro do relé |
| **Adulteração** | Altera 1 bit do pacote (cabeçalho, IV ou cifra) | HMAC-SHA256 (Encrypt-then-MAC sobre `AAD+IV+cifra`) | `tests/test_cyphertext.py`, `tests/test_security_controls.py` |
| **Replay/MitM no handshake** | Reenvia INIT antigo ou troca chaves/participantes | Assinaturas vinculadas ao contexto, nonce/timestamp, replay persistente, transcript no HKDF e confirmação HMAC | `tests/test_api_communication.py`, `tests/test_security_controls.py` |
| **Troca de identidade** | Serve outra chave de identidade depois | TOFU bloqueia automaticamente; re-confiança exige confirmação manual do fingerprint fora de banda | Log `[TOFU] ALERTA MITM` |
| **Replay** | Reenvia um pacote capturado | `seq` + janela deslizante de 64 + `ts` dentro do payload autenticado | `tests/test_replay_protection.py`, `tests/test_relay_protection.py` |
| **Reflexão** | Devolve o pacote ao remetente | Chaves independentes por direção + campo `sid` | `tests/test_replay_protection.py`, `tests/test_security_controls.py` |
| **Roubo do arquivo SQLite local** | Copia `alice_history.db` | Chave privada ECDSA cifrada pela `local_storage_key` (Argon2id); chave de sessão não é salva em disco | Abrir o SQLite no vídeo (`local_identity`, ausência de `established_sessions`) |
| **Força bruta / enumeração** | Múltiplas tentativas de login/registro | Rate limit (`429`, 5 tentativas / 15 min por IP e usuário) + resposta idêntica no login | `server/tests/test_auth_and_friends.py` |
| **Payload gigante / DoS** | Envia corpos HTTP ou frames WebSocket enormes | Limites de tamanho (`413` HTTP > 256 KiB, `1009` WS > 64 KiB / envelope > 32 KiB) e fila offline limitada (50 msgs / 24h) | `server/tests/test_auth_and_friends.py`, `tests/test_api_communication.py` |

---

## 7. Onde está cada coisa no código

| Conceito | Arquivo / função |
|---|---|
| Split-Key da senha (`Argon2id` + `HKDF`) | [`crypto.py`](../client/backend/src/backend/crypto.py) → `PasswordKeyDeriver.derive_master_keys` |
| Identidade ECDSA, assinar e verificar | [`crypto.py`](../client/backend/src/backend/crypto.py) → `IdentityKeyManager` |
| ECDH e HKDF da chave de sessão | [`crypto.py`](../client/backend/src/backend/crypto.py) → `ECDHManager.derive_sym_key` |
| `enc_key` e `mac_key`, Serpent-CBC, HMAC | [`serpent_enc.py`](../client/backend/src/backend/serpent_enc.py) → `SerpentProtocol` |
| Rotação de chaves por época e direção | [`key_rotations.py`](../client/backend/src/backend/key_rotations.py) → `KeyRotations` |
| Janela deslizante anti-replay (64 posições) | [`relay_protection.py`](../client/backend/src/backend/relay_protection.py) → `ReplayWindow` |
| Sessão, Safety Number, cabeçalho anti-replay | [`session.py`](../client/backend/src/backend/session.py) → `SecureSession` |
| Handshake, TOFU, entrega de mensagens e `OFFLINE_ACK` | [`relay_client.py`](../client/backend/src/backend/relay_client.py) |
| Cofre SQLite (identidade + `kdf_salt`, histórico, TOFU) | [`storage.py`](../client/backend/src/backend/storage.py) |
| Login, cadastro, Split-Key e validação Bearer (`401`/`403`) | [`local_auth.py`](../client/backend/src/backend/local_auth.py) |
| Rotas HTTP da API Local e CORS restrito | [`routes.py`](../client/backend/src/backend/routes.py) e [`api.py`](../client/backend/src/backend/api.py) |
| Limites de tamanho e formato | [`limits.py` (cliente)](../client/backend/src/backend/limits.py) e [`limits.py` (relé)](../server/src/server/limits.py) |
| Relé: JWT sem padrão, Argon2id, rate limit, amizades e fila offline | [`auth.py`](../server/src/server/auth.py), [`__init__.py`](../server/src/server/__init__.py) e [`database.py`](../server/src/server/database.py) |
| Logs de auditoria (fingerprints, cabeçalhos, sem segredos) | [`audit.py` (cliente)](../client/backend/src/backend/audit.py) e [`audit.py` (relé)](../server/src/server/audit.py) |

---

## 8. Limitações honestas

- **Sem forward secrecy contínuo (*ratchet*):** a chave da sessão ativa permanece em memória; se ela vazar, as mensagens daquela sessão ficam expostas (há rotação por época derivada da chave de sessão, mas não *ratchet* por mensagem). O logout ou encerramento do backend descarta a sessão. Melhoria: *Double Ratchet*.
- **Não-repúdio fora do escopo (decisão explícita — Opção B):** o `HMAC-SHA256` usa chave compartilhada entre os dois participantes, autenticando o canal entre eles, mas não servindo como prova de autoria para terceiros (pois ambos conhecem a chave).
- **Protocolo customizado sem auditoria independente:** `Serpent-CBC + HMAC-SHA256` foi escolha acadêmica da equipe; em produção seria preferível um AEAD padrão (ex.: AES-GCM ou ChaCha20-Poly1305) e protocolo auditado.
- **Anti-replay por sessão:** usa janela deslizante de 64 sequências em memória; os contadores não persistem entre sessões. Um novo handshake cria novas chaves e mensagens antigas pendentes não podem ser decifradas.
- **Integridade local incompleta:** o histórico de mensagens usa AES-GCM com chave derivada da `local_storage_key`, mas as chaves públicas fixadas em `trusted_identities` ainda não têm autenticação própria. Restrinja também as permissões do arquivo SQLite ao usuário local.
- **TLS/WSS em produção via proxy reverso:** o relé aceita tráfego de produção somente quando o proxy confiável encaminha HTTPS/WSS; URLs HTTPS/WSS são obrigatórias no cliente e a documentação pública fica desativada fora do modo de desenvolvimento. O `CORS` permanece restrito às origens autorizadas.
- **Metadados visíveis ao relé:** quem fala com quem, grafo de amizades, horários e tamanho dos pacotes. A rota `/audit-log` do relé só fica disponível em desenvolvimento; fora desse modo retorna `404`.
- **Tokens separados por fronteira:** a interface recebe um token aleatório da API local; o JWT do relé permanece apenas no backend local, que o usa nas chamadas ao relé e no WebSocket. O token local ainda é mantido em `sessionStorage`, então XSS pode chamar a API local enquanto a sessão estiver ativa.
- **Proteção de memória limitada pelo runtime:** `close()` descarta referências às chaves e substitui alguns campos por `b""`, mas Python/CPython não garante que os bytes anteriores sejam apagados da memória.
- **Implementação Serpent sem garantia de tempo constante:** `hmac.HMAC.verify()` valida o MAC pela biblioteca `cryptography`; não foi verificada uma garantia equivalente para a implementação Serpent de `pyserpent`.
- **TOFU + Safety Number:** a segurança no primeiro contato depende de os usuários conferirem o Safety Number fora de banda.
- **Sem conversa entre não-amigos:** decisão de escopo da POC (*Friends-Only Routing*).

---

## 9. Perguntas e respostas para a apresentação

**1. O que é uma curva elíptica e por que usá-la?**
É o conjunto de pontos que satisfazem `y² = x³ + ax + b (mod p)`. Permite criptografia assimétrica com chaves bem menores que o RSA para o mesmo nível de segurança (384 bits de curva ≈ 7680 bits de RSA).

**2. O que é a SECP384R1?**
Uma curva padronizada pelo NIST (P-384) com `p = 2³⁸⁴ − 2¹²⁸ − 2⁹⁶ + 2³² − 1`, `a = −3`, um `b` fixo e um ponto base `G` público. Oferece cerca de 192 bits de segurança.

**3. Como o ECDH cria um segredo sem enviá-lo?**
Cada lado multiplica a sua chave privada pelo ponto público do outro. Como `a·(b·G) = b·(a·G)`, os dois chegam ao mesmo ponto. Quem observa só vê `a·G` e `b·G`, e obter `a·b·G` exige resolver o ECDLP.

**4. Por que não usar o segredo do ECDH direto como chave?**
Ele é uma coordenada de ponto, com estrutura matemática. O HKDF o transforma em chaves uniformes e independentes, e o `info` evita reuso entre usos diferentes.

**5. Por que precisa de ECDSA se já existe ECDH?**
O ECDH não autentica quem está do outro lado. Sem assinatura, um atacante no meio faria um ECDH com cada um e leria tudo (MitM).

**6. O que é o HMAC e por que não um hash simples?**
É um hash com chave: `H((K⊕opad) ‖ H((K⊕ipad) ‖ m))`. Um hash simples pode ser recalculado por qualquer um; o HMAC exige a chave, então prova autenticidade e integridade.

**7. O que é Encrypt-then-MAC e por que usar?**
Cifra primeiro e autentica o texto **cifrado**. O receptor verifica o HMAC antes de decifrar, então pacotes adulterados nunca chegam à decifragem. É a ordem mais segura.

**8. Por que um IV aleatório?**
No CBC, repetir o IV com a mesma chave revelaria quando duas mensagens começam igual. O IV aleatório garante cifras diferentes para textos iguais.

**9. Por que duas chaves (`enc_key` e `mac_key`)?**
Usar a mesma chave em duas primitivas diferentes pode criar interações perigosas. Derivamos duas chaves independentes por HKDF.

**10. Como o Serpent cifra um bloco?**
Em 32 rodadas: XOR com a chave da rodada → 8 S-boxes de 4 bits em paralelo → transformação linear de difusão. A última rodada termina com um XOR final de chave.

**11. O relé consegue ler as mensagens?**
Não: ele não tem a chave de sessão. Ele vê apenas cabeçalho (`SKR1+época`), IV, cifra, HMAC e metadados.

**12. E se o relé for malicioso?**
No primeiro contato ele poderia entregar uma identidade falsa. O **Safety Number** revelaria o ataque se os usuários o conferissem. Depois do primeiro contato, o **TOFU** bloquearia a troca.

**13. O que acontece se um pacote for reenviado?**
O `seq` já foi marcado na janela deslizante de 64 posições (ou está antigo fora da janela): o receptor descarta e registra `REPLAY DETECTADO`.

**14. Por que um novo handshake pode acontecer após o login ou reinício?**
Para manter forward secrecy, a chave privada ECDH é descartada após a derivação e a chave de sessão não é salva em disco. Sessões terminam no logout ou ao reiniciar o backend; mensagens cifradas antigas pendentes não podem ser decifradas pela nova sessão.

**15. O que o relé guarda sobre mim?**
Usuário, hash Argon2id do `relay_login_secret`, chave pública de identidade, lista de amigos e pacotes cifrados pendentes.

**16. Por que o Serpent?**
Escolha da equipe: o algoritmo nos pareceu interessante. Fatos de apoio: finalista do concurso AES, 32 rodadas e margem de segurança conservadora. Como o CBC não autentica, adicionamos HMAC-SHA256.
