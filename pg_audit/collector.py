"""Coleta SOMENTE LEITURA de metadados e configuracoes de um servidor PostgreSQL.

Garantias de seguranca (em camadas):
  1. a sessao abre com default_transaction_read_only=on (o proprio servidor recusa qualquer escrita);
  2. toda consulta passa por _guard(): so SELECT/SHOW/WITH, um comando por vez;
  3. nenhuma linha de tabela de usuario e lida: apenas catalogos do sistema (pg_settings, pg_roles, ...).
Consultas que exigem privilegio que o usuario nao tem viram "nao verificado" (SKIP), sem abortar a auditoria.
"""
from __future__ import annotations

import re
from typing import Any

SESSION_OPTIONS = (
    "-c default_transaction_read_only=on "
    "-c statement_timeout=15000 "
    "-c idle_in_transaction_session_timeout=15000 "
    "-c application_name=pg-audit"
)

SETTINGS_WANTED = [
    "server_version_num", "listen_addresses", "port", "ssl", "ssl_min_protocol_version",
    "password_encryption", "log_connections", "log_disconnections", "log_statement",
    "log_line_prefix", "logging_collector", "archive_mode", "archive_command", "wal_level",
    "data_checksums", "fsync", "full_page_writes", "statement_timeout",
    "idle_in_transaction_session_timeout", "shared_preload_libraries",
]

_READONLY_START = re.compile(r"^\s*(SELECT|SHOW|WITH)\b", re.IGNORECASE)


class NotReadOnly(ValueError):
    """Consulta rejeitada pelo guarda de somente leitura."""


def _guard(sql: str) -> None:
    corpo = sql.strip().rstrip(";")
    if ";" in corpo or not _READONLY_START.match(corpo):
        raise NotReadOnly(f"consulta recusada (so SELECT/SHOW, um comando): {corpo[:60]!r}")


def _q(conn, sql: str, params: Any = None) -> list[dict]:
    _guard(sql)
    with conn.cursor() as cur:
        cur.execute(sql, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]


def _try(conn, notes: list[str], oque: str, sql: str, params: Any = None) -> list[dict] | None:
    import psycopg2

    try:
        return _q(conn, sql, params)
    except psycopg2.Error as e:  # sem privilegio, view inexistente na versao etc.
        notes.append(f"{oque}: nao verificado (codigo {e.pgcode or '?'}, {type(e).__name__})")
        return None


SQL_SESSAO = """SELECT current_user AS usuario, current_setting('is_superuser') = 'on' AS superusuario,
       (SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()) AS conexao_ssl,
       current_database() AS banco"""
SQL_SETTINGS = "SELECT name, setting FROM pg_settings WHERE name = ANY(%s)"
SQL_ROLES = """SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication,
       rolbypassrls, rolvaliduntil::text AS rolvaliduntil
  FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY rolname"""
SQL_HBA = """SELECT line_number, type, database::text AS database, user_name::text AS user_name,
       address, netmask, auth_method, error
  FROM pg_hba_file_rules ORDER BY line_number"""
SQL_EXT = "SELECT extname, extversion FROM pg_extension ORDER BY extname"
SQL_DBS = """SELECT d.datname, d.datistemplate, d.datallowconn,
       EXISTS (SELECT 1 FROM aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
                WHERE a.grantee = 0 AND a.privilege_type = 'CONNECT') AS public_connect
  FROM pg_database d ORDER BY d.datname"""
SQL_SCHEMA_PUBLIC = """SELECT EXISTS (SELECT 1 FROM aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a
                WHERE a.grantee = 0 AND a.privilege_type = 'CREATE') AS public_create
  FROM pg_namespace n WHERE n.nspname = 'public'"""
SQL_ARCHIVER = """SELECT archived_count, failed_count, last_archived_time::text AS last_archived_time,
       last_failed_time::text AS last_failed_time,
       (last_failed_time IS NOT NULL AND (last_archived_time IS NULL OR last_failed_time > last_archived_time)) AS falhando
  FROM pg_stat_archiver"""

TODAS_AS_CONSULTAS = [SQL_SESSAO, SQL_SETTINGS, SQL_ROLES, SQL_HBA, SQL_EXT, SQL_DBS, SQL_SCHEMA_PUBLIC, SQL_ARCHIVER]


def collect(conn) -> dict:
    """Devolve um 'snapshot' (dict simples, serializavel em JSON) com tudo que as regras precisam."""
    conn.autocommit = True  # um erro de privilegio nao contamina as consultas seguintes
    notes: list[str] = []
    sessao = _try(conn, notes, "sessao", SQL_SESSAO)
    settings = _try(conn, notes, "pg_settings", SQL_SETTINGS, (SETTINGS_WANTED,)) or []
    schema = _try(conn, notes, "schema public", SQL_SCHEMA_PUBLIC)
    arch = _try(conn, notes, "pg_stat_archiver", SQL_ARCHIVER)
    return {
        "sessao": sessao[0] if sessao else {},
        "settings": {r["name"]: r["setting"] for r in settings},
        "roles": _try(conn, notes, "pg_roles", SQL_ROLES),
        "hba": _try(conn, notes, "pg_hba_file_rules", SQL_HBA),
        "extensoes": _try(conn, notes, "pg_extension", SQL_EXT),
        "bancos": _try(conn, notes, "pg_database", SQL_DBS),
        "schema_public_create": schema[0]["public_create"] if schema else None,
        "archiver": arch[0] if arch else None,
        "notas": notes,
    }
