import copy
import json
from datetime import date

import pytest

from pg_audit import checks, collector
from pg_audit.cli import main
from pg_audit.demo import snapshot_demo


def bom():
    """Servidor bem configurado: nenhuma regra deve falhar."""
    s = copy.deepcopy(snapshot_demo())
    s["settings"].update({"server_version_num": "180001", "listen_addresses": "localhost", "ssl": "on",
                          "password_encryption": "scram-sha-256", "log_connections": "on", "log_disconnections": "on",
                          "log_statement": "ddl", "log_line_prefix": "%m [%p] %u@%d ", "archive_mode": "on",
                          "data_checksums": "on", "idle_in_transaction_session_timeout": "600000"})
    s["roles"] = [r for r in s["roles"] if r["rolname"] == "postgres"]
    s["hba"] = [{"line_number": 1, "type": "local", "address": None, "netmask": None, "auth_method": "peer", "error": None},
                {"line_number": 2, "type": "hostssl", "address": "10.0.0.0", "netmask": "255.0.0.0", "auth_method": "scram-sha-256", "error": None}]
    s["extensoes"] = [{"extname": "plpgsql", "extversion": "1.0"}]
    s["bancos"] = [{"datname": "loja", "datistemplate": False, "datallowconn": True, "public_connect": False}]
    s["schema_public_create"] = False
    return s


def por_id(achados):
    return {a.id: a for a in achados}


def test_servidor_bom_nao_tem_falhas():
    falhas = [a for a in checks.avaliar(bom()) if a.status == "FALHA"]
    assert falhas == [], [(a.id, a.detalhe) for a in falhas]
    assert checks.pontuacao(checks.avaliar(bom())) == 100


def test_demo_encontra_os_problemas_plantados():
    r = por_id(checks.avaliar(snapshot_demo()))
    assert r["PG-002"].severidade == "ALTO"          # listen *
    assert r["PG-003"].severidade == "ALTO"          # ssl off exposto
    assert r["PG-005"].severidade == "MEDIO"         # md5
    assert r["PG-006"].severidade == "CRITICO"       # trust na rede
    assert r["PG-007"].status == "FALHA"             # 2 superusuarios
    assert r["PG-010"].status == "FALHA"             # CREATE no public
    assert r["PG-016"].status == "FALHA"             # dblink


def test_versao_fora_de_suporte_e_proxima_do_fim():
    s = bom()
    s["settings"]["server_version_num"] = "140011"
    assert checks.versao(s, hoje=date(2026, 11, 22)).severidade == "ALTO"
    s["settings"]["server_version_num"] = "150004"
    assert checks.versao(s, hoje=date(2026, 11, 22)).severidade == "BAIXO"
    s["settings"]["server_version_num"] = "180001"
    assert checks.versao(s, hoje=date(2026, 11, 22)).status == "OK"


def test_ssl_off_so_em_localhost_e_baixo():
    s = bom()
    s["settings"]["ssl"] = "off"
    assert checks.ssl(s).severidade == "BAIXO"


def test_log_connections_em_lista_do_pg18_conta_como_ligado():
    s = bom()
    s["settings"]["log_connections"] = "receipt,authentication"
    assert checks.logs_conexao(s).status == "OK"


def test_sem_permissao_vira_nao_verificado():
    s = bom()
    s["hba"] = None
    s["roles"] = None
    r = por_id(checks.avaliar(s))
    assert r["PG-006"].status == "NAO_VERIFICADO"
    assert r["PG-007"].status == "NAO_VERIFICADO"


def test_arquivamento_falhando_e_alto():
    s = bom()
    s["archiver"] = {"failed_count": 3, "last_failed_time": "2026-11-22", "falhando": True}
    assert checks.backup_wal(s).severidade == "ALTO"


@pytest.mark.parametrize("sql", ["UPDATE t SET a=1", "SELECT 1; DROP TABLE x", "  delete from t", "CREATE ROLE x"])
def test_guarda_recusa_escrita(sql):
    with pytest.raises(collector.NotReadOnly):
        collector._guard(sql)


def test_todas_as_consultas_do_coletor_passam_no_guarda():
    for sql in collector.TODAS_AS_CONSULTAS:
        collector._guard(sql)


def test_cli_demo_json_e_falhar_em(capsys):
    assert main(["--demo", "--formato", "json"]) == 0
    dados = json.loads(capsys.readouterr().out)
    assert dados["pontuacao"] < 50
    assert main(["--demo", "--falhar-em", "ALTO"]) == 2
