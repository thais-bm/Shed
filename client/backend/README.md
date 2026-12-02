## API local

O backend local deriva `local_storage_key` e `relay_login_secret` via Split-Key (**Argon2id** com sal aleatório de 16 bytes + `HKDF-SHA256`), mantém a chave privada de identidade ECDSA cifrada no SQLite em `data/<usuario>_history.db`, realiza o handshake ECDH obrigatoriamente assinado com ECDSA (com fixação TOFU e Safety Number estável), cifra e decifra mensagens com **Serpent-256 CBC + HMAC-SHA256 (Encrypt-then-MAC)** com chaves por época e direção e proteção anti-replay em janela deslizante de 64 sequências.

Todas as rotas protegidas (`/auth/logout`, `/users/*`, `/friends/*`, `/chat/*`) exigem o cabeçalho `Authorization: Bearer <token>` vinculado ao usuário ativo (`401` sem token, `403` para token de outro usuário). As chaves de sessão e os contadores anti-replay ficam apenas em memória (*Forward Secrecy por sessão*).

Na pasta `client/backend`, sincronize as dependências:

```powershell
uv sync
```

Inicie a primeira instância local (ex: porta 8001):

```powershell
uv run uvicorn backend.api:app --reload --host 127.0.0.1 --port 8001
```

Para testar um segundo usuário na mesma máquina, abra outro terminal na mesma pasta e use outra porta (ex: porta 8002):

```powershell
uv run uvicorn backend.api:app --reload --host 127.0.0.1 --port 8002
```

Para testar as dependências e a criptografia:

```powershell
uv run pytest
```

Em produção, defina `SHED_ENV=production`,
`SHED_RELAY_HTTP_URL=https://<dominio-do-rele>` e
`SHED_RELAY_WS_URL=wss://<dominio-do-rele>`. O backend exige URLs HTTPS/WSS,
desativa `/docs`, `/redoc` e `/openapi.json` e deve continuar vinculado a
`127.0.0.1`, sem `--reload`. O relé deve estar publicado somente por um proxy
reverso TLS confiável.

Com as duas instâncias e o servidor relé (`:8000`) em execução, use a documentação interativa:

- Instância 1: `http://127.0.0.1:8001/docs`
- Instância 2: `http://127.0.0.1:8002/docs`

### Fluxo de Uso no Swagger UI (`/docs`)
1. Crie a conta em `POST /auth/register` (informando `username` e `password`).
2. Clique no botão verde **Authorize** no topo da página e faça login com seu `username` e `password` (`OAuth2PasswordBearer`).
3. Envie e aceite convite de amizade em `/friends/request/{contato}` e `/friends/accept/{contato}`.
4. Inicie o handshake seguro em `POST /chat/start/{contato}`, confira o código em `GET /chat/safety-number/{contato}` e envie mensagens em `POST /chat/send/{contato}`.