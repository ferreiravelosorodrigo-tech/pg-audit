# pg-audit

Auditoria **somente leitura** de segurança e confiabilidade do PostgreSQL, com relatório mapeado para a ISO/IEC 27002:2022.

Pensado para servidores de pequenas empresas e projetos pessoais: em segundos mostra se o banco aceita conexão sem senha, se está exposto na rede sem criptografia, se há registro de acessos e se existe proteção para recuperar dados.

```
$ python -m pg_audit --demo
pg-audit | DEMONSTRACAO (servidor ficticio) | 2026-11-22 08:51 -0300
Pontuacao: 0/100 | CRITICO: 1 ALTO: 3 MEDIO: 5 BAIXO: 7

[FALHA] CRITICO PG-006 Regras de acesso (pg_hba.conf)
          linha 93: metodo md5 (prefira scram-sha-256); linha 93: aceita qualquer endereco IP sem exigir SSL; linha 95: 'host' com trust (entra sem senha)
          -> Trocar trust/password/md5 por scram-sha-256, restringir enderecos e usar hostssl.
[FALHA] ALTO    PG-001 Versao com suporte
          PostgreSQL 14 saiu de suporte em 12/11/2026: nao recebe mais correcoes de seguranca.
...
```

Exemplo de relatório completo para cliente: [docs/exemplo_relatorio.md](docs/exemplo_relatorio.md).

## Por que é seguro rodar em produção

1. A sessão abre com `default_transaction_read_only=on`: o próprio servidor recusa qualquer escrita.
2. Toda consulta passa por um guarda que só aceita `SELECT`/`SHOW`, um comando por vez (testado).
3. Só lê catálogos do sistema (`pg_settings`, `pg_roles`, `pg_hba_file_rules`...). **Nenhuma linha de tabela de usuário é lida.**
4. A senha nunca vai na linha de comando: use `PGPASSWORD` ou `~/.pgpass`, como no `psql`.

Verificações que exigem privilégio que a conta não tem aparecem como **não verificado**, sem interromper a auditoria.

## Uso

```bash
python -m venv .venv && .venv/bin/pip install psycopg2-binary
.venv/bin/python -m pg_audit --host 127.0.0.1 --port 5432 -d meubanco -U auditor            # terminal
.venv/bin/python -m pg_audit ... --formato md -o relatorio.md                               # relatório
.venv/bin/python -m pg_audit ... --formato json --falhar-em ALTO                            # CI: sai com 2
.venv/bin/python -m pg_audit ... --salvar-snapshot snap.json                                # coleta uma vez
.venv/bin/python -m pg_audit --snapshot snap.json --formato md                              # reaudita offline
```

Conta recomendada para auditorias recorrentes (sem superusuário):

```sql
CREATE ROLE auditor LOGIN PASSWORD '...';
GRANT pg_monitor, pg_read_all_settings TO auditor;
-- opcional, para ler o pg_hba.conf (confira na documentação da sua versão):
-- GRANT SELECT ON pg_hba_file_rules TO auditor; GRANT EXECUTE ON FUNCTION pg_hba_file_rules() TO auditor;
```

## O que é verificado

| ID | Verificação | ISO 27002 |
|---|---|---|
| PG-001 | Versão ainda com suporte de segurança | 8.8 |
| PG-002 | Interfaces de rede em que o servidor escuta | 8.20 |
| PG-003 / 004 | SSL/TLS ligado e versão mínima de TLS | 8.24 |
| PG-005 | Algoritmo de senha (scram-sha-256 x md5) | 8.5 |
| PG-006 | Regras do pg_hba.conf: trust, senha em texto puro, qualquer IP sem SSL | 8.5, 8.20 |
| PG-007 / 008 | Superusuários e privilégios elevados em contas comuns | 8.2 |
| PG-009 / 010 | CONNECT e CREATE liberados para PUBLIC | 8.3 |
| PG-011 / 012 / 013 | Registro de conexões, de comandos (DDL/pgaudit) e contexto nos logs | 8.15, 8.16 |
| PG-014 | Arquivamento de WAL e falhas de arquivamento | 8.13 |
| PG-015 | fsync, full_page_writes e checksums de dados | 8.13 |
| PG-016 | Extensões que acessam arquivos, outros servidores ou rodam código não confinado | 8.9 |
| PG-017 | Limites de tempo para sessões esquecidas | 8.9 |

## Limitações (honestas)

- Audita **configuração**, não a aplicação, e não substitui teste de intrusão.
- **Não sabe se existe backup nem se a restauração foi testada** — só se o arquivamento de WAL está ligado e funcionando.
- Não conhece o contexto de rede: um banco em contêiner publicado só em `127.0.0.1` aparece como "escuta em todas as interfaces". O relatório deve ser lido por alguém que conheça a infraestrutura.
- O mapeamento ISO 27002 é orientativo; não é certificação nem parecer de conformidade.

## Desenvolvimento

```bash
.venv/bin/pip install pytest && .venv/bin/python -m pytest -q
```

As regras são funções puras (`snapshot -> achado`), testadas sem servidor; a coleta fica isolada em `collector.py`.

## Aviso

Use apenas em servidores que você administra ou com autorização por escrito do responsável.

---

**English summary:** read-only PostgreSQL security & reliability audit (network exposure, TLS, pg_hba rules, privileges, logging, WAL archiving, data integrity), with text/JSON/Markdown output and ISO/IEC 27002:2022 control mapping. Safe by design: read-only session, SELECT-only guard, no user data read.
