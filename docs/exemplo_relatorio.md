# Relatorio de auditoria PostgreSQL

- **Servidor:** DEMONSTRACAO (servidor ficticio)
- **Data:** 2026-11-22 08:51 -0300
- **Pontuacao:** 0/100 (1 critico, 3 alto, 5 medio, 7 baixo)

> Auditoria somente leitura de configuracao. Nao substitui teste de intrusao, revisao de aplicacao nem teste de restauracao de backup. Mapeamento ISO/IEC 27002:2022 orientativo.

## Resumo

| ID | Verificacao | Resultado | Severidade | ISO 27002 |
|---|---|---|---|---|
| PG-006 | Regras de acesso (pg_hba.conf) | FALHA | CRITICO | 8.5, 8.20 |
| PG-001 | Versao com suporte | FALHA | ALTO | 8.8 |
| PG-002 | Interfaces de rede expostas | FALHA | ALTO | 8.20 |
| PG-003 | Criptografia das conexoes (SSL/TLS) | FALHA | ALTO | 8.24, 8.20 |
| PG-005 | Algoritmo de senha | FALHA | MEDIO | 8.5 |
| PG-007 | Contas de superusuario | FALHA | MEDIO | 8.2 |
| PG-010 | CREATE no schema public | FALHA | MEDIO | 8.3 |
| PG-011 | Registro de conexoes | FALHA | MEDIO | 8.15, 8.16 |
| PG-014 | Arquivamento de WAL (recuperacao pontual) | FALHA | MEDIO | 8.13 |
| PG-008 | Privilegios elevados sem superusuario | FALHA | BAIXO | 8.2 |
| PG-009 | CONNECT liberado para PUBLIC | FALHA | BAIXO | 8.3 |
| PG-012 | Registro de comandos (auditoria) | FALHA | BAIXO | 8.15 |
| PG-013 | Contexto nas linhas de log | FALHA | BAIXO | 8.15 |
| PG-015 | Protecao contra corrupcao de dados | FALHA | BAIXO | 8.13 |
| PG-016 | Extensoes com acesso externo | FALHA | BAIXO | 8.9 |
| PG-017 | Limites de tempo de sessao | FALHA | BAIXO | 8.9 |
| PG-004 | Versao minima de TLS | n/v | - | 8.24 |
| PG-018 | Conta usada nesta auditoria | info | - | - |

## Achados e recomendacoes

### PG-006 - Regras de acesso (pg_hba.conf) (CRITICO)

**Situacao:** linha 93: metodo md5 (prefira scram-sha-256); linha 93: aceita qualquer endereco IP sem exigir SSL; linha 95: 'host' com trust (entra sem senha)

**Recomendacao:** Trocar trust/password/md5 por scram-sha-256, restringir enderecos e usar hostssl.

**Controles:** 8.5 Autenticacao segura, 8.20 Seguranca de redes

### PG-001 - Versao com suporte (ALTO)

**Situacao:** PostgreSQL 14 saiu de suporte em 12/11/2026: nao recebe mais correcoes de seguranca.

**Recomendacao:** Planejar a atualizacao para uma versao suportada (pg_upgrade ou dump/restore).

**Controles:** 8.8 Gestao de vulnerabilidades tecnicas

### PG-002 - Interfaces de rede expostas (ALTO)

**Situacao:** listen_addresses = '*': o servidor aceita conexoes em todas as interfaces de rede.

**Recomendacao:** Restringir listen_addresses aos enderecos necessarios e bloquear a porta no firewall.

**Controles:** 8.20 Seguranca de redes

### PG-003 - Criptografia das conexoes (SSL/TLS) (ALTO)

**Situacao:** ssl = off com o servidor acessivel pela rede: senhas e dados trafegam sem criptografia.

**Recomendacao:** Ativar ssl = on com certificado e exigir hostssl no pg_hba.conf.

**Controles:** 8.24 Uso de criptografia, 8.20 Seguranca de redes

### PG-005 - Algoritmo de senha (MEDIO)

**Situacao:** password_encryption = md5 (MD5 e fraco e esta sendo descontinuado).

**Recomendacao:** Usar scram-sha-256 e redefinir as senhas para que sejam regravadas no novo formato.

**Controles:** 8.5 Autenticacao segura

### PG-007 - Contas de superusuario (MEDIO)

**Situacao:** 2 contas de login com superusuario: postgres, app_loja.

**Recomendacao:** Deixar so uma conta administrativa; aplicacoes devem usar contas com o minimo de privilegio.

**Controles:** 8.2 Direitos de acesso privilegiado

### PG-010 - CREATE no schema public (MEDIO)

**Situacao:** Qualquer conta pode criar objetos no schema public do banco auditado (padrao antes do PostgreSQL 15).

**Recomendacao:** REVOKE CREATE ON SCHEMA public FROM PUBLIC.

**Controles:** 8.3 Restricao de acesso a informacao

### PG-011 - Registro de conexoes (MEDIO)

**Situacao:** log_connections = off, log_disconnections = off: tentativas de acesso nao ficam registradas.

**Recomendacao:** Ligar os dois para ter trilha de quem acessou e quando.

**Controles:** 8.15 Registros (logs), 8.16 Atividades de monitoramento

### PG-014 - Arquivamento de WAL (recuperacao pontual) (MEDIO)

**Situacao:** archive_mode = off: sem recuperacao para um ponto no tempo; so e possivel voltar ao ultimo backup completo.

**Recomendacao:** Se a perda de horas de dados for inaceitavel, configurar arquivamento de WAL (ex.: pgBackRest). Esta ferramenta NAO verifica se existem backups nem se a restauracao foi testada.

**Controles:** 8.13 Backup das informacoes

### PG-008 - Privilegios elevados sem superusuario (BAIXO)

**Situacao:** relatorios (createdb)

**Recomendacao:** Confirmar se cada privilegio e necessario; createrole e bypassrls merecem atencao especial.

**Controles:** 8.2 Direitos de acesso privilegiado

### PG-009 - CONNECT liberado para PUBLIC (BAIXO)

**Situacao:** Qualquer conta pode conectar em: loja (padrao do PostgreSQL).

**Recomendacao:** REVOKE CONNECT ON DATABASE ... FROM PUBLIC e conceder so a quem precisa.

**Controles:** 8.3 Restricao de acesso a informacao

### PG-012 - Registro de comandos (auditoria) (BAIXO)

**Situacao:** log_statement = none e sem pgaudit: alteracoes de estrutura (DDL) nao ficam registradas.

**Recomendacao:** Usar log_statement = ddl (no minimo) ou a extensao pgaudit.

**Controles:** 8.15 Registros (logs)

### PG-013 - Contexto nas linhas de log (BAIXO)

**Situacao:** log_line_prefix = '%m [%p] ' nao inclui %u, %d.

**Recomendacao:** Exemplo: log_line_prefix = '%m [%p] %u@%d %h '.

**Controles:** 8.15 Registros (logs)

### PG-015 - Protecao contra corrupcao de dados (BAIXO)

**Situacao:** data_checksums = off: corrupcao silenciosa no disco pode passar despercebida.

**Recomendacao:** Avaliar pg_checksums --enable numa janela de manutencao (exige servidor parado).

**Controles:** 8.13 Backup das informacoes

### PG-016 - Extensoes com acesso externo (BAIXO)

**Situacao:** Instaladas: dblink (acessam arquivos, outros servidores ou rodam codigo nao confinado).

**Recomendacao:** Manter so se usadas, e restringir quem pode executa-las.

**Controles:** 8.9 Gestao de configuracao

### PG-017 - Limites de tempo de sessao (BAIXO)

**Situacao:** statement_timeout e idle_in_transaction_session_timeout desligados: uma sessao esquecida pode travar tabelas.

**Recomendacao:** Definir idle_in_transaction_session_timeout (ex.: 10min) por banco ou por conta de aplicacao.

**Controles:** 8.9 Gestao de configuracao

## Nao verificado

- PG-004 Versao minima de TLS: SSL desligado ou parametro indisponivel.

