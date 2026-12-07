"""Linha de comando do pg-audit.

A senha NUNCA vai na linha de comando (ficaria no historico do shell): use PGPASSWORD ou ~/.pgpass,
como em qualquer ferramenta baseada na libpq.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checks import ORDEM, avaliar
from .demo import snapshot_demo
from .report import agora, como_json, markdown, texto


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pg-audit", description="Auditoria somente leitura de seguranca e confiabilidade do PostgreSQL.")
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--dbname", "-d", default=None)
    ap.add_argument("--user", "-U", default=None)
    ap.add_argument("--formato", choices=("texto", "json", "md"), default="texto")
    ap.add_argument("--saida", "-o", type=Path, help="grava o relatorio neste arquivo")
    ap.add_argument("--salvar-snapshot", type=Path, help="grava os dados coletados (JSON) para reauditar offline")
    ap.add_argument("--snapshot", type=Path, help="audita um snapshot salvo, sem conectar")
    ap.add_argument("--demo", action="store_true", help="audita um servidor ficticio mal configurado (sem banco)")
    ap.add_argument("--falhar-em", choices=[k for k in ORDEM if k != "INFO"],
                    help="codigo de saida 2 se houver falha desta severidade ou pior (uso em CI)")
    ap.add_argument("--version", action="version", version=f"pg-audit {__version__}")
    a = ap.parse_args(argv)

    if a.demo:
        snap, servidor = snapshot_demo(), "DEMONSTRACAO (servidor ficticio)"
    elif a.snapshot:
        snap, servidor = json.loads(a.snapshot.read_text()), f"snapshot {a.snapshot.name}"
    else:
        import psycopg2
        from .collector import SESSION_OPTIONS, collect
        kw = {k: v for k, v in (("host", a.host), ("port", a.port), ("dbname", a.dbname), ("user", a.user)) if v is not None}
        try:
            conn = psycopg2.connect(connect_timeout=10, options=SESSION_OPTIONS, **kw)
        except psycopg2.OperationalError as e:
            print(f"erro de conexao: {str(e).strip().splitlines()[0]}", file=sys.stderr)
            return 1
        try:
            snap = collect(conn)
        finally:
            conn.close()
        sv = snap.get("settings", {}).get("server_version_num", "?")
        servidor = f"PostgreSQL {sv} em {a.host or 'socket local'}:{a.port or 5432}/{snap.get('sessao', {}).get('banco', '?')}"
        if a.salvar_snapshot:
            a.salvar_snapshot.write_text(json.dumps(snap, ensure_ascii=False, indent=2, default=str))

    achados = avaliar(snap)
    meta = {"servidor": servidor, "quando": agora(), "versao_pg_audit": __version__, "notas": snap.get("notas", [])}
    saida = {"texto": texto, "json": como_json, "md": markdown}[a.formato](achados, meta)
    if a.saida:
        a.saida.write_text(saida + "\n")
        print(f"relatorio gravado em {a.saida}")
    else:
        print(saida)

    if a.falhar_em:
        limite = ORDEM[a.falhar_em]
        if any(x.status == "FALHA" and ORDEM[x.severidade] <= limite for x in achados):
            return 2
    return 0
