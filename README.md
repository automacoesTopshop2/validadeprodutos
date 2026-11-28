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
3. Configure `NODE_ENV=production` e `PGSSL_MODE=verify-full`.
4. Gere o domínio público do serviço e configure `PUBLIC_ORIGIN` com a origem HTTPS exata, por exemplo `https://validade.exemplo.com`.
5. Configure `TRUST_PROXY_HOPS` conforme a topologia real. Use `1` somente se houver exatamente um proxy confiável antes do app. A aplicação recusa conexão ao banco sem validação TLS em produção.

O PostgreSQL do Railway pode usar uma CA própria. Para validação estrita, exporte o certificado público da CA pelo serviço do banco (`railway ssh --project <projeto> --service <serviço-postgres> --environment <ambiente> -- export-ssl-ca`) e configure o conteúdo PEM em `PGSSL_CA`. Use `PGSSL_MODE=verify-full`; se o certificado não corresponder ao hostname, `verify-ca` valida a CA mas não o hostname. Não copie a chave privada do banco.

O banco é criado e recebe `data/produtos_seed.json` quando a tabela está vazia.

## Login e estoque do Stockfy

O login do site usa o login do Stockfy (`POST /api/Auth/login`). A senha não é persistida; o token do Stockfy fica somente na memória do processo. O navegador recebe uma sessão em cookie `HttpOnly`, `SameSite=Strict`, com atributo `Secure` em produção. Reiniciar o processo encerra as sessões. As sessões e os contadores de limite de tentativas são locais ao processo; use uma única réplica até adotar armazenamento compartilhado.

O botão **Atualizar do Stockfy** busca o estoque paginado e inclui suplementos novos no cadastro de consumo. O servidor limita cada leitura do estoque a 50.000 posições e aplica timeout às chamadas externas.

Variável opcional: `STOCKFY_API_URL` (padrão `https://api.stockfylog.com`).

## Atualizar a lista de produtos

No site, use **Atualizar lista de produtos** e envie uma planilha `Produtos_analise.xlsx` (colunas SKU, Subcategoria, Item). A interface envia em lotes de até 1.000 registros; o limite por arquivo é 50.000 linhas.

## API

As rotas protegidas usam o cookie `HttpOnly` criado no login.

- `POST /api/login` — `{usuario, senha}`; devolve cookie de sessão e `{usuario, depositantes}`.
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
npm start
```

Para banco local sem TLS, defina `PGSSL_MODE=disable`. Essa opção não é aceita em produção.

`PGSSL_MODE=require` mantém a criptografia, mas desativa a validação do certificado e da identidade do servidor; use somente como contingência temporária quando não for possível configurar a CA.

## Segurança e limitações conhecidas

O login e as permissões de usuário são fornecidos pelo Stockfy; este app não tem cadastro próprio, papéis administrativos ou mecanismo de MFA. Por isso, MFA e permissões por função ainda precisam ser resolvidos com o provedor de identidade antes de serem declarados implementados. O cadastro de consumo no PostgreSQL continua compartilhado entre os usuários do app, pois o modelo atual não associa esses registros a um depositante.

A interface ainda usa manipuladores JavaScript inline e carrega SheetJS de CDN; a CSP mantém `unsafe-inline` por compatibilidade. Hospedar SheetJS localmente e migrar os manipuladores para eventos registrados no código são pendências para habilitar uma CSP estrita.




