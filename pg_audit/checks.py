"""Regras de auditoria: funcoes puras snapshot -> Finding. Nao tocam no banco (testaveis sem servidor)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date

ORDEM = {"CRITICO": 0, "ALTO": 1, "MEDIO": 2, "BAIXO": 3, "INFO": 4}

# ISO/IEC 27002:2022 - mapeamento ORIENTATIVO (nao e certificacao nem parecer de conformidade)
ISO = {
    "8.2": "Direitos de acesso privilegiado",
    "8.3": "Restricao de acesso a informacao",
    "8.5": "Autenticacao segura",
    "8.8": "Gestao de vulnerabilidades tecnicas",
    "8.9": "Gestao de configuracao",
    "8.13": "Backup das informacoes",
    "8.15": "Registros (logs)",
    "8.16": "Atividades de monitoramento",
    "8.20": "Seguranca de redes",
    "8.24": "Uso de criptografia",
}

# Fim de suporte por versao principal (fonte: postgresql.org/support/versioning). Atualize quando sair versao nova.
EOL = {12: date(2024, 11, 21), 13: date(2025, 11, 13), 14: date(2026, 11, 12), 15: date(2027, 11, 11),
       16: date(2028, 11, 9), 17: date(2029, 11, 8), 18: date(2030, 11, 14)}

LOCAIS = {"localhost", "127.0.0.1", "::1", ""}
EXT_RISCO = {"dblink", "postgres_fdw", "file_fdw", "adminpack", "plpython3u", "plperlu", "pltclu", "lo"}


@dataclass
class Finding:
    id: str
    titulo: str
    status: str            # FALHA | OK | NAO_VERIFICADO | INFO
    severidade: str = ""   # so para FALHA: CRITICO | ALTO | MEDIO | BAIXO
    detalhe: str = ""
    recomendacao: str = ""
    iso: list[str] = field(default_factory=list)

    def dict(self) -> dict:
        return asdict(self)


def _s(snap: dict, nome: str, padrao: str | None = None) -> str | None:
    return snap.get("settings", {}).get(nome, padrao)


def _exposto(snap: dict) -> bool:
    la = _s(snap, "listen_addresses") or ""
    return any(a.strip() not in LOCAIS for a in la.split(","))


def versao(snap, hoje: date | None = None) -> Finding:
    hoje = hoje or date.today()
    num = _s(snap, "server_version_num")
    if not num:
        return Finding("PG-001", "Versao com suporte", "NAO_VERIFICADO", iso=["8.8"])
    maior = int(num) // 10000
    fim = EOL.get(maior)
    if fim is None:
        return Finding("PG-001", "Versao com suporte", "INFO", detalhe=f"PostgreSQL {maior}: fora da tabela de suporte desta ferramenta; confira em postgresql.org.", iso=["8.8"])
    if hoje > fim:
        return Finding("PG-001", "Versao com suporte", "FALHA", "ALTO",
                       f"PostgreSQL {maior} saiu de suporte em {fim:%d/%m/%Y}: nao recebe mais correcoes de seguranca.",
                       "Planejar a atualizacao para uma versao suportada (pg_upgrade ou dump/restore).", ["8.8"])
    dias = (fim - hoje).days
    if dias < 365:
        return Finding("PG-001", "Versao com suporte", "FALHA", "BAIXO",
                       f"PostgreSQL {maior} perde suporte em {fim:%d/%m/%Y} ({dias} dias).",
                       "Incluir a atualizacao no planejamento dos proximos meses.", ["8.8"])
    return Finding("PG-001", "Versao com suporte", "OK", detalhe=f"PostgreSQL {maior}, suporte ate {fim:%d/%m/%Y}.", iso=["8.8"])


def escuta(snap) -> Finding:
    la = _s(snap, "listen_addresses")
    if la is None:
        return Finding("PG-002", "Interfaces de rede expostas", "NAO_VERIFICADO", iso=["8.20"])
    if any(a.strip() in ("*", "0.0.0.0", "::") for a in la.split(",")):
        return Finding("PG-002", "Interfaces de rede expostas", "FALHA", "ALTO",
                       f"listen_addresses = '{la}': o servidor aceita conexoes em todas as interfaces de rede.",
                       "Restringir listen_addresses aos enderecos necessarios e bloquear a porta no firewall.", ["8.20"])
    if _exposto(snap):
        return Finding("PG-002", "Interfaces de rede expostas", "INFO",
                       detalhe=f"listen_addresses = '{la}': confira se essas interfaces sao so de rede interna.", iso=["8.20"])
    return Finding("PG-002", "Interfaces de rede expostas", "OK", detalhe="Escuta apenas em localhost.", iso=["8.20"])


def ssl(snap) -> Finding:
    v = _s(snap, "ssl")
    if v is None:
        return Finding("PG-003", "Criptografia das conexoes (SSL/TLS)", "NAO_VERIFICADO", iso=["8.24"])
    if v == "on":
        return Finding("PG-003", "Criptografia das conexoes (SSL/TLS)", "OK", detalhe="ssl = on.", iso=["8.24"])
    if _exposto(snap):
        return Finding("PG-003", "Criptografia das conexoes (SSL/TLS)", "FALHA", "ALTO",
                       "ssl = off com o servidor acessivel pela rede: senhas e dados trafegam sem criptografia.",
                       "Ativar ssl = on com certificado e exigir hostssl no pg_hba.conf.", ["8.24", "8.20"])
    return Finding("PG-003", "Criptografia das conexoes (SSL/TLS)", "FALHA", "BAIXO",
                   "ssl = off, mas o servidor so escuta em localhost (risco baixo enquanto continuar assim).",
                   "Ativar SSL antes de abrir o servidor para a rede.", ["8.24"])


def tls_minimo(snap) -> Finding:
    v = _s(snap, "ssl_min_protocol_version")
    if v is None or _s(snap, "ssl") != "on":
        return Finding("PG-004", "Versao minima de TLS", "NAO_VERIFICADO", detalhe="SSL desligado ou parametro indisponivel.", iso=["8.24"])
    if v in ("TLSv1", "TLSv1.1"):
        return Finding("PG-004", "Versao minima de TLS", "FALHA", "ALTO", f"ssl_min_protocol_version = {v} (protocolo obsoleto).",
                       "Usar TLSv1.2 ou TLSv1.3.", ["8.24"])
    return Finding("PG-004", "Versao minima de TLS", "OK", detalhe=f"ssl_min_protocol_version = {v}.", iso=["8.24"])


def cifra_senha(snap) -> Finding:
    v = _s(snap, "password_encryption")
    if v is None:
        return Finding("PG-005", "Algoritmo de senha", "NAO_VERIFICADO", iso=["8.5"])
    if v == "scram-sha-256":
        return Finding("PG-005", "Algoritmo de senha", "OK", detalhe="password_encryption = scram-sha-256.", iso=["8.5"])
    return Finding("PG-005", "Algoritmo de senha", "FALHA", "MEDIO", f"password_encryption = {v} (MD5 e fraco e esta sendo descontinuado).",
                   "Usar scram-sha-256 e redefinir as senhas para que sejam regravadas no novo formato.", ["8.5"])


def hba(snap) -> Finding:
    regras = snap.get("hba")
    if regras is None:
        return Finding("PG-006", "Regras de acesso (pg_hba.conf)", "NAO_VERIFICADO",
                       detalhe="Sem permissao para ler pg_hba_file_rules (normalmente so superusuario).", iso=["8.5", "8.20"])
    problemas, pior = [], None
    def marca(sev, txt):
        nonlocal pior
        problemas.append(txt)
        pior = sev if pior is None or ORDEM[sev] < ORDEM[pior] else pior
    for r in regras:
        if r.get("error"):
            marca("MEDIO", f"linha {r['line_number']}: regra com erro de sintaxe")
            continue
        metodo, tipo, end = r.get("auth_method"), r.get("type"), (r.get("address") or "")
        if metodo == "trust":
            marca("CRITICO" if tipo != "local" else "ALTO", f"linha {r['line_number']}: '{tipo}' com trust (entra sem senha)")
        elif metodo == "password":
            marca("ALTO", f"linha {r['line_number']}: metodo 'password' (senha em texto puro)")
        elif metodo == "md5":
            marca("MEDIO", f"linha {r['line_number']}: metodo md5 (prefira scram-sha-256)")
        if tipo in ("host", "hostnossl") and end in ("0.0.0.0", "::", "all") and (r.get("netmask") in (None, "0.0.0.0", "::")):
            marca("ALTO", f"linha {r['line_number']}: aceita qualquer endereco IP sem exigir SSL")
    if not problemas:
        return Finding("PG-006", "Regras de acesso (pg_hba.conf)", "OK", detalhe=f"{len(regras)} regras sem problemas conhecidos.", iso=["8.5", "8.20"])
    return Finding("PG-006", "Regras de acesso (pg_hba.conf)", "FALHA", pior, "; ".join(problemas[:8]),
                   "Trocar trust/password/md5 por scram-sha-256, restringir enderecos e usar hostssl.", ["8.5", "8.20"])


def superusuarios(snap) -> Finding:
    roles = snap.get("roles")
    if roles is None:
        return Finding("PG-007", "Contas de superusuario", "NAO_VERIFICADO", iso=["8.2"])
    sup = [r["rolname"] for r in roles if r["rolsuper"] and r["rolcanlogin"]]
    if len(sup) > 1:
        return Finding("PG-007", "Contas de superusuario", "FALHA", "MEDIO", f"{len(sup)} contas de login com superusuario: {', '.join(sup)}.",
                       "Deixar so uma conta administrativa; aplicacoes devem usar contas com o minimo de privilegio.", ["8.2"])
    return Finding("PG-007", "Contas de superusuario", "OK", detalhe=f"{len(sup)} conta(s) de superusuario com login.", iso=["8.2"])


def privilegios_altos(snap) -> Finding:
    roles = snap.get("roles")
    if roles is None:
        return Finding("PG-008", "Privilegios elevados sem superusuario", "NAO_VERIFICADO", iso=["8.2"])
    alvo = [f"{r['rolname']} ({', '.join(k[3:] for k in ('rolcreaterole', 'rolcreatedb', 'rolreplication', 'rolbypassrls') if r[k])})"
            for r in roles if r["rolcanlogin"] and not r["rolsuper"]
            and any(r[k] for k in ("rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls"))]
    if alvo:
        return Finding("PG-008", "Privilegios elevados sem superusuario", "FALHA", "BAIXO", "; ".join(alvo),
                       "Confirmar se cada privilegio e necessario; createrole e bypassrls merecem atencao especial.", ["8.2"])
    return Finding("PG-008", "Privilegios elevados sem superusuario", "OK", detalhe="Nenhuma conta comum com privilegio elevado.", iso=["8.2"])


def conexao_publica(snap) -> Finding:
    dbs = snap.get("bancos")
    if dbs is None:
        return Finding("PG-009", "CONNECT liberado para PUBLIC", "NAO_VERIFICADO", iso=["8.3"])
    abertos = [d["datname"] for d in dbs if d["public_connect"] and not d["datistemplate"] and d["datallowconn"]]
    if abertos:
        return Finding("PG-009", "CONNECT liberado para PUBLIC", "FALHA", "BAIXO",
                       f"Qualquer conta pode conectar em: {', '.join(abertos)} (padrao do PostgreSQL).",
                       "REVOKE CONNECT ON DATABASE ... FROM PUBLIC e conceder so a quem precisa.", ["8.3"])
    return Finding("PG-009", "CONNECT liberado para PUBLIC", "OK", iso=["8.3"])


def schema_public(snap) -> Finding:
    v = snap.get("schema_public_create")
    if v is None:
        return Finding("PG-010", "CREATE no schema public", "NAO_VERIFICADO", iso=["8.3"])
    if v:
        return Finding("PG-010", "CREATE no schema public", "FALHA", "MEDIO",
                       "Qualquer conta pode criar objetos no schema public do banco auditado (padrao antes do PostgreSQL 15).",
                       "REVOKE CREATE ON SCHEMA public FROM PUBLIC.", ["8.3"])
    return Finding("PG-010", "CREATE no schema public", "OK", iso=["8.3"])


def logs_conexao(snap) -> Finding:
    c, d = _s(snap, "log_connections"), _s(snap, "log_disconnections")
    if c is None or d is None:
        return Finding("PG-011", "Registro de conexoes", "NAO_VERIFICADO", iso=["8.15"])
    # PG18 aceita listas em log_connections (ex.: 'receipt,authentication'); vazio/off = desligado
    lig = lambda v: v not in ("off", "", "false", "0")
    if lig(c) and lig(d):
        return Finding("PG-011", "Registro de conexoes", "OK", detalhe="log_connections e log_disconnections ligados.", iso=["8.15"])
    return Finding("PG-011", "Registro de conexoes", "FALHA", "MEDIO",
                   f"log_connections = {c or 'off'}, log_disconnections = {d}: tentativas de acesso nao ficam registradas.",
                   "Ligar os dois para ter trilha de quem acessou e quando.", ["8.15", "8.16"])


def logs_comandos(snap) -> Finding:
    ls = _s(snap, "log_statement")
    libs = _s(snap, "shared_preload_libraries", "") or ""
    if ls is None:
        return Finding("PG-012", "Registro de comandos (auditoria)", "NAO_VERIFICADO", iso=["8.15"])
    if "pgaudit" in libs:
        return Finding("PG-012", "Registro de comandos (auditoria)", "OK", detalhe="Extensao pgaudit carregada.", iso=["8.15"])
    if ls in ("ddl", "mod", "all"):
        return Finding("PG-012", "Registro de comandos (auditoria)", "OK", detalhe=f"log_statement = {ls}.", iso=["8.15"])
    return Finding("PG-012", "Registro de comandos (auditoria)", "FALHA", "BAIXO",
                   "log_statement = none e sem pgaudit: alteracoes de estrutura (DDL) nao ficam registradas.",
                   "Usar log_statement = ddl (no minimo) ou a extensao pgaudit.", ["8.15"])


def prefixo_log(snap) -> Finding:
    p = _s(snap, "log_line_prefix")
    if p is None:
        return Finding("PG-013", "Contexto nas linhas de log", "NAO_VERIFICADO", iso=["8.15"])
    falta = [k for k, n in (("%t", "hora"), ("%u", "usuario"), ("%d", "banco")) if k not in p and not (k == "%t" and "%m" in p)]
    if falta:
        return Finding("PG-013", "Contexto nas linhas de log", "FALHA", "BAIXO",
                       f"log_line_prefix = '{p}' nao inclui {', '.join(falta)}.",
                       "Exemplo: log_line_prefix = '%m [%p] %u@%d %h '.", ["8.15"])
    return Finding("PG-013", "Contexto nas linhas de log", "OK", detalhe=f"log_line_prefix = '{p}'.", iso=["8.15"])


def backup_wal(snap) -> Finding:
    am = _s(snap, "archive_mode")
    if am is None:
        return Finding("PG-014", "Arquivamento de WAL (recuperacao pontual)", "NAO_VERIFICADO", iso=["8.13"])
    if am == "off":
        return Finding("PG-014", "Arquivamento de WAL (recuperacao pontual)", "FALHA", "MEDIO",
                       "archive_mode = off: sem recuperacao para um ponto no tempo; so e possivel voltar ao ultimo backup completo.",
                       "Se a perda de horas de dados for inaceitavel, configurar arquivamento de WAL (ex.: pgBackRest). "
                       "Esta ferramenta NAO verifica se existem backups nem se a restauracao foi testada.", ["8.13"])
    arch = snap.get("archiver") or {}
    if arch.get("falhando"):
        return Finding("PG-014", "Arquivamento de WAL (recuperacao pontual)", "FALHA", "ALTO",
                       f"O arquivamento esta falhando (falhas: {arch.get('failed_count')}, ultima: {arch.get('last_failed_time')}).",
                       "Corrigir o archive_command; o disco de WAL pode encher e parar o banco.", ["8.13"])
    return Finding("PG-014", "Arquivamento de WAL (recuperacao pontual)", "OK", detalhe=f"archive_mode = {am}, sem falhas recentes.", iso=["8.13"])


def integridade(snap) -> Finding:
    f, fpw, ck = _s(snap, "fsync"), _s(snap, "full_page_writes"), _s(snap, "data_checksums")
    if f is None:
        return Finding("PG-015", "Protecao contra corrupcao de dados", "NAO_VERIFICADO", iso=["8.13"])
    if f == "off" or fpw == "off":
        return Finding("PG-015", "Protecao contra corrupcao de dados", "FALHA", "CRITICO",
                       f"fsync = {f}, full_page_writes = {fpw}: uma queda de energia pode corromper o banco.",
                       "Religar fsync e full_page_writes (so se desligam em bancos descartaveis).", ["8.13"])
    if ck == "off":
        return Finding("PG-015", "Protecao contra corrupcao de dados", "FALHA", "BAIXO",
                       "data_checksums = off: corrupcao silenciosa no disco pode passar despercebida.",
                       "Avaliar pg_checksums --enable numa janela de manutencao (exige servidor parado).", ["8.13"])
    return Finding("PG-015", "Protecao contra corrupcao de dados", "OK", detalhe="fsync, full_page_writes e checksums ligados.", iso=["8.13"])


def extensoes(snap) -> Finding:
    ext = snap.get("extensoes")
    if ext is None:
        return Finding("PG-016", "Extensoes com acesso externo", "NAO_VERIFICADO", iso=["8.9"])
    risco = sorted(e["extname"] for e in ext if e["extname"] in EXT_RISCO)
    if risco:
        return Finding("PG-016", "Extensoes com acesso externo", "FALHA", "BAIXO",
                       f"Instaladas: {', '.join(risco)} (acessam arquivos, outros servidores ou rodam codigo nao confinado).",
                       "Manter so se usadas, e restringir quem pode executa-las.", ["8.9"])
    return Finding("PG-016", "Extensoes com acesso externo", "OK",
                   detalhe=f"{len(ext)} extensao(oes): {', '.join(e['extname'] for e in ext) or 'nenhuma'}.", iso=["8.9"])


def timeouts(snap) -> Finding:
    st, it = _s(snap, "statement_timeout"), _s(snap, "idle_in_transaction_session_timeout")
    if st is None or it is None:
        return Finding("PG-017", "Limites de tempo de sessao", "NAO_VERIFICADO", iso=["8.9"])
    if st == "0" and it == "0":
        return Finding("PG-017", "Limites de tempo de sessao", "FALHA", "BAIXO",
                       "statement_timeout e idle_in_transaction_session_timeout desligados: uma sessao esquecida pode travar tabelas.",
                       "Definir idle_in_transaction_session_timeout (ex.: 10min) por banco ou por conta de aplicacao.", ["8.9"])
    return Finding("PG-017", "Limites de tempo de sessao", "OK", iso=["8.9"])


def conta_da_auditoria(snap) -> Finding:
    s = snap.get("sessao") or {}
    if s.get("superusuario"):
        return Finding("PG-018", "Conta usada nesta auditoria", "INFO",
                       detalhe=f"A auditoria rodou como superusuario ({s.get('usuario')}).",
                       recomendacao="Para auditorias recorrentes, criar uma conta so de leitura com pg_monitor e pg_read_all_settings.")
    return Finding("PG-018", "Conta usada nesta auditoria", "INFO", detalhe=f"Conta: {s.get('usuario')} (sem superusuario).")


REGRAS = [versao, escuta, ssl, tls_minimo, cifra_senha, hba, superusuarios, privilegios_altos, conexao_publica,
          schema_public, logs_conexao, logs_comandos, prefixo_log, backup_wal, integridade, extensoes, timeouts,
          conta_da_auditoria]


def avaliar(snap: dict) -> list[Finding]:
    return [regra(snap) for regra in REGRAS]


def pontuacao(achados: list[Finding]) -> int:
    peso = {"CRITICO": 25, "ALTO": 12, "MEDIO": 6, "BAIXO": 2}
    return max(0, 100 - sum(peso.get(a.severidade, 0) for a in achados if a.status == "FALHA"))
