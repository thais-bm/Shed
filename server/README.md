## Servidor relé

O relé mantém as conexões WebSocket dos usuários e encaminha cada envelope
JSON para o usuário informado no campo `to`. Ele não acessa nem decifra o
conteúdo das mensagens.

Na pasta `server`, instale as dependências e inicie o relé:

```powershell
uv sync
$jwtSecretBytes = New-Object byte[] 32
$jwtSecretGenerator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $jwtSecretGenerator.GetBytes($jwtSecretBytes)
    $env:SHED_JWT_SECRET = [Convert]::ToBase64String($jwtSecretBytes)
} finally {
    $jwtSecretGenerator.Dispose()
}
uv run uvicorn server:app --reload --host 127.0.0.1 --port 8000 --ws-max-size 65536
```

As APIs local e do relé limitam corpos HTTP a 256 KiB e usernames a 32
caracteres (mínimo de 3). O relé também limita mensagens WebSocket a 64 KiB e
envelopes JSON a 32 KiB; a API local limita o texto de cada mensagem a 2500
bytes UTF-8 para que os envelopes cifrados caibam nesse limite. Requisições HTTP
acima do limite recebem `413`; envelopes WebSocket grandes são fechados com o
código `1009`.

O servidor falha no startup se `SHED_JWT_SECRET` estiver ausente, for curto ou
usar o segredo de desenvolvimento conhecido. Em produção, configure-o por um
gerenciador de segredos; não use o segredo temporário de desenvolvimento.

### Execução de produção atrás de proxy TLS

Em produção, defina `SHED_ENV=production` no relé e no backend do cliente. O
relé continua vinculado a `127.0.0.1:8000`; termine TLS em um proxy reverso
(por exemplo, Caddy ou Nginx) e encaminhe HTTPS/WSS para esse endereço,
incluindo `X-Forwarded-Proto: https`. Configure `SHED_TRUSTED_PROXY_IPS` com
os IPs exatos dos proxies, sem curingas; o padrão é `127.0.0.1`. O relé rejeita
HTTP/WS sem TLS encaminhado e desativa `/docs`, `/redoc` e `/openapi.json`.

Inicie o relé sem `--reload`, mantendo o bind local:

```powershell
$env:SHED_ENV = "production"
$env:SHED_TRUSTED_PROXY_IPS = "127.0.0.1"
uv run uvicorn server:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips $env:SHED_TRUSTED_PROXY_IPS --ws-max-size 65536
```

Configure no backend do cliente `SHED_RELAY_HTTP_URL=https://<dominio-do-rele>`
e `SHED_RELAY_WS_URL=wss://<dominio-do-rele>`. Em modo de produção, o backend
recusa URLs HTTP/WS e desativa a documentação; inicie-o também sem
`--reload`, sempre com `--host 127.0.0.1`. O middleware local também bloqueia
requisições recebidas de endereços não-loopback.

Login (`/auth/login` e `/auth/token`) e registro (`/auth/register`) compartilham
um limite de 5 tentativas por IP e por nome de usuário em uma janela móvel de
15 minutos. Ao exceder o limite, o servidor responde `429` com `Retry-After`.
Falhas de login por usuário inexistente ou senha incorreta retornam a mesma
resposta. O contador é mantido em memória por processo; implantações com vários
workers devem usar um limitador compartilhado entre processos.

O WebSocket `/ws/{username}` exige JWT válido exclusivamente no cabeçalho
`Authorization: Bearer`; tokens em query string não são aceitos. A fila offline (*Store-and-Forward*)
aplica TTL de 24 horas e limite de 50 mensagens por destinatário (retornando
`OFFLINE_QUEUE_FULL` quando cheia), removendo cada pacote somente após `OFFLINE_ACK`.
O CORS é restrito às origens configuradas em `SHED_ALLOWED_ORIGINS` (ou às origens
locais padrão `127.0.0.1`/`localhost` nas portas `5173` e `5174`).

O cliente local deve ser iniciado separadamente, na pasta `client/backend`,
em outra porta:

```powershell
uv run uvicorn backend.api:app --reload --host 127.0.0.1 --port 8001
```

Verificações rápidas no navegador:

- Relé: `http://127.0.0.1:8000/health`
- API local: `http://127.0.0.1:8001/health`
- Documentação da API local: `http://127.0.0.1:8001/docs`