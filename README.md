# validadeprodutos

Análise de validade do estoque exportado do Stockfy, com regra de consumo para suplementos.

## Regra

- Suplementos usam o prazo estimado de consumo (unidades ÷ dose diária, ou dias informados manualmente) e os dias de entrega para calcular o limite de venda.
- Demais produtos entram em validade curta quando vencem em até 90 dias.
- Suplementos sem quantidade identificável no título aparecem para cadastro quando vencem em até 180 dias.
- Ajustes manuais do cadastro de consumo são preservados nas importações seguintes.

## Deploy no Railway

1. Crie o serviço a partir deste repositório.
2. Adicione PostgreSQL e configure `DATABASE_URL=${{Postgres.DATABASE_URL}}`.
3. Configure `NODE_ENV=production`, `PGSSL_MODE=verify-full` e `MFA_ENCRYPTION_KEY` com uma chave aleatória de 32 bytes em Base64 ou 64 caracteres hexadecimais. Guarde a chave apenas nas variáveis do Railway; perder ou trocar essa chave impede a leitura dos segredos TOTP já cadastrados.
4. Gere o domínio público do serviço e configure `PUBLIC_ORIGIN` com a origem HTTPS exata, por exemplo `https://validade.exemplo.com`.
5. Configure `TRUST_PROXY_HOPS` conforme a topologia real. Use `1` somente se houver exatamente um proxy confiável antes do app. A aplicação recusa conexão ao banco sem validação TLS em produção.

O PostgreSQL do Railway pode usar uma CA própria. Para validação estrita, exporte o certificado público da CA pelo serviço do banco (`railway ssh --project <projeto> --service <serviço-postgres> --environment <ambiente> -- export-ssl-ca`) e configure o conteúdo PEM em `PGSSL_CA`. Use `PGSSL_MODE=verify-full`; se o certificado não corresponder ao hostname, `verify-ca` valida a CA mas não o hostname. Não copie a chave privada do banco.

No primeiro login de cada usuário, o site exige cadastrar um autenticador TOTP e guardar os 10 códigos de recuperação. Nos próximos logins, exige o código TOTP ou um código de recuperação. Gere a chave de criptografia no PowerShell e cadastre a saída diretamente no Railway, sem enviá-la pelo chat:

```powershell
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
[Convert]::ToBase64String($bytes)
$rng.Dispose()
```

O banco é criado e recebe `data/produtos_seed.json` quando a tabela está vazia.

## Login e estoque do Stockfy

O login do site usa o login do Stockfy (`POST /api/Auth/login`). A senha não é persistida; o token do Stockfy fica somente na memória do processo. O navegador recebe uma sessão em cookie `HttpOnly`, `SameSite=Strict`, com atributo `Secure` em produção. Reiniciar o processo encerra as sessões. As sessões e os contadores de limite de tentativas são locais ao processo; use uma única réplica até adotar armazenamento compartilhado.

O botão **Atualizar do Stockfy** busca o estoque paginado e inclui suplementos novos no cadastro de consumo. O servidor limita cada leitura do estoque a 50.000 posições e aplica timeout às chamadas externas.

Variável opcional: `STOCKFY_API_URL` (padrão `https://api.stockfylog.com`).

## Atualizar a lista de produtos

No site, use **Atualizar lista de produtos** e envie uma planilha `Produtos_analise.xlsx` (colunas SKU, Subcategoria, Item). A interface envia em lotes de até 1.000 registros; o limite por arquivo é 50.000 linhas.

## Filtros e visualizações

Cada coluna das quatro abas possui um funil com os valores encontrados no estoque. Filtros de colunas diferentes são combinados, e a busca geral continua funcionando junto deles. A paginação e as exportações CSV/XLSX usam o resultado filtrado inteiro.

O botão **Colunas** permite esconder e reordenar colunas. **Salvar como…** guarda a busca, os filtros, a ordenação e as colunas da aba atual. Essas visualizações são particulares e ficam no `localStorage`, separadas por usuário e depositante; portanto, permanecem somente naquele navegador e computador.

A paginação permite escolher 25, 50, 100, 250 ou 500 itens por página. A preferência fica guardada por usuário, depositante e aba, e também faz parte das visualizações salvas.

## API

As rotas protegidas usam o cookie `HttpOnly` criado no login.

- `POST /api/login` — `{usuario, senha}`; devolve cookie de sessão e `{usuario, depositantes}`.
- `POST /api/mfa/iniciar` / `POST /api/mfa/confirmar` — matrícula TOTP obrigatória no primeiro acesso.
- `POST /api/mfa/verificar-login` — valida TOTP ou um código de recuperação no login.
- `POST /api/logout` — encerra a sessão atual.
- `GET /api/sessao` — consulta a sessão atual.
- `POST /api/sessao/depositante` — `{depositanteId}`; escolhe um depositante autorizado pelo Stockfy.
- `GET /api/stockfy/estoque?depositante=` — estoque no formato da planilha.
- `POST /api/stockfy/sincronizar-produtos` — inclui suplementos novos.
- `GET /api/produtos` — cadastro de consumo.
- `PUT /api/produtos/:codigo` — `{unidades, dose_dia, dias_consumo, ignorar}`.
- `POST /api/importar` — lista `[{codigo, subcategoria, nome}]`, até 1.000 itens por chamada.

## Execução local

Com TLS no PostgreSQL:

```powershell
$env:DATABASE_URL='postgres://...'
$env:PGSSL_MODE='verify-full'
$env:MFA_ENCRYPTION_KEY='<chave local estável de 32 bytes em Base64>'
npm start
```

Para banco local sem TLS, defina `PGSSL_MODE=disable`. Essa opção não é aceita em produção.

`PGSSL_MODE=require` mantém a criptografia, mas desativa a validação do certificado e da identidade do servidor; use somente como contingência temporária quando não for possível configurar a CA.

## Segurança e limitações conhecidas

O Stockfy valida o primeiro fator (usuário e senha). O próprio site exige TOTP em aplicativo autenticador para liberar o uso e nos logins seguintes; segredos TOTP são cifrados com AES-256-GCM no PostgreSQL e os códigos de recuperação são armazenados como HMAC. Não há cadastro próprio de contas nem papéis administrativos, e o cadastro de consumo no PostgreSQL continua compartilhado entre os usuários.

As sessões e os limites de tentativas permanecem locais ao processo, então a implantação deve usar uma réplica. Não existe recuperação automática do autenticador: o usuário deve guardar os códigos de recuperação e a equipe deve preservar `MFA_ENCRYPTION_KEY` em um gerenciador de segredos.

A interface ainda usa manipuladores JavaScript inline e carrega SheetJS de CDN; a CSP mantém `unsafe-inline` por compatibilidade. Hospedar SheetJS localmente e migrar os manipuladores para eventos registrados no código são pendências para habilitar uma CSP estrita.




