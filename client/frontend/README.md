# Shed — Frontend Web (React + Vite)

Interface web do cliente **Shed**, responsável apenas pela camada de apresentação e comunicação HTTP autenticada (`Authorization: Bearer`) com a **API Local** do usuário (`client/backend`). Nenhuma chave privada ou operação criptográfica roda no navegador.

## Funcionalidades
- Cadastro, login e logout (`sessionStorage` guarda apenas o Bearer token da sessão).
- Busca de usuários, envio/aceite/recusa de solicitações de amizade (com estados `"Pendente"` e `"Amigos"`).
- Lista de conversas, histórico de mensagens com barra de scroll estilizada e alternância de tema claro/escuro.
- Modal de **Safety Number** com verificação manual fora de banda e alerta caso o código mude em relação ao confirmado localmente.

## Como executar

Na pasta `client/frontend`:

```bash
npm install
npm run dev
```

Para conectar em uma porta específica da API local (ex.: segunda instância na porta `8002`):

```powershell
$env:VITE_API_BASE_URL="http://127.0.0.1:8002"
npm run dev -- --host 127.0.0.1 --port 5174
```

## Testes automatizados

```bash
npm test -- --run
```

Para mais detalhes sobre a arquitetura e o roadmap de segurança, veja [README.md](../../README.md) e [TODO.md](../../TODO.md).
