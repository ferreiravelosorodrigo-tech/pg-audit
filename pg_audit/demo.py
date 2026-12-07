"""Snapshot ficticio de um servidor mal configurado: serve para a demonstracao (--demo) e para os testes."""


def snapshot_demo() -> dict:
    return {
        "sessao": {"usuario": "postgres", "superusuario": True, "conexao_ssl": False, "banco": "loja"},
        "settings": {
            "server_version_num": "140011", "listen_addresses": "*", "port": "5432", "ssl": "off",
            "ssl_min_protocol_version": "TLSv1.2", "password_encryption": "md5", "log_connections": "off",
            "log_disconnections": "off", "log_statement": "none", "log_line_prefix": "%m [%p] ",
            "archive_mode": "off", "wal_level": "replica", "data_checksums": "off", "fsync": "on",
            "full_page_writes": "on", "statement_timeout": "0", "idle_in_transaction_session_timeout": "0",
            "shared_preload_libraries": "",
        },
        "roles": [
            {"rolname": "postgres", "rolsuper": True, "rolcreaterole": True, "rolcreatedb": True, "rolcanlogin": True,
             "rolreplication": True, "rolbypassrls": True, "rolvaliduntil": None},
            {"rolname": "app_loja", "rolsuper": True, "rolcreaterole": False, "rolcreatedb": False, "rolcanlogin": True,
             "rolreplication": False, "rolbypassrls": False, "rolvaliduntil": None},
            {"rolname": "relatorios", "rolsuper": False, "rolcreaterole": False, "rolcreatedb": True, "rolcanlogin": True,
             "rolreplication": False, "rolbypassrls": False, "rolvaliduntil": None},
        ],
        "hba": [
            {"line_number": 89, "type": "local", "database": "{all}", "user_name": "{all}", "address": None, "netmask": None, "auth_method": "peer", "error": None},
            {"line_number": 93, "type": "host", "database": "{all}", "user_name": "{all}", "address": "0.0.0.0", "netmask": "0.0.0.0", "auth_method": "md5", "error": None},
            {"line_number": 95, "type": "host", "database": "{loja}", "user_name": "{relatorios}", "address": "192.168.0.0", "netmask": "255.255.255.0", "auth_method": "trust", "error": None},
        ],
        "extensoes": [{"extname": "plpgsql", "extversion": "1.0"}, {"extname": "dblink", "extversion": "1.2"}],
        "bancos": [
            {"datname": "loja", "datistemplate": False, "datallowconn": True, "public_connect": True},
            {"datname": "template1", "datistemplate": True, "datallowconn": True, "public_connect": True},
        ],
        "schema_public_create": True,
        "archiver": {"archived_count": 0, "failed_count": 0, "last_archived_time": None, "last_failed_time": None, "falhando": False},
        "notas": [],
    }
