"""Saidas: texto (terminal), JSON (integracao/CI) e Markdown (relatorio para o cliente)."""
from __future__ import annotations

import json
import sys
from datetime import datetime

from .checks import ISO, ORDEM, Finding, pontuacao

ROTULO = {"FALHA": "FALHA", "OK": "ok", "NAO_VERIFICADO": "n/v", "INFO": "info"}
COR = {"CRITICO": "\033[1;31m", "ALTO": "\033[31m", "MEDIO": "\033[33m", "BAIXO": "\033[36m"}


def _ordenar(achados: list[Finding]) -> list[Finding]:
    st = {"FALHA": 0, "NAO_VERIFICADO": 1, "INFO": 2, "OK": 3}
    return sorted(achados, key=lambda a: (st[a.status], ORDEM.get(a.severidade, 9), a.id))


def _resumo(achados):
    falhas = [a for a in achados if a.status == "FALHA"]
    por = {s: sum(1 for a in falhas if a.severidade == s) for s in ORDEM if s != "INFO"}
    return falhas, por


def texto(achados: list[Finding], meta: dict, cor: bool | None = None) -> str:
    cor = sys.stdout.isatty() if cor is None else cor
    falhas, por = _resumo(achados)
    linhas = [f"pg-audit | {meta.get('servidor', '?')} | {meta.get('quando')}",
              f"Pontuacao: {pontuacao(achados)}/100 | " + " ".join(f"{k}: {v}" for k, v in por.items()), ""]
    for a in _ordenar(achados):
        sev = a.severidade or ""
        c, r = (COR.get(sev, ""), "\033[0m") if cor and sev else ("", "")
        linhas.append(f"[{ROTULO[a.status]:>5}] {c}{sev:<7}{r} {a.id} {a.titulo}")
        if a.detalhe and a.status != "OK":
            linhas.append(f"          {a.detalhe}")
        if a.recomendacao and a.status == "FALHA":
            linhas.append(f"          -> {a.recomendacao}")
    for n in meta.get("notas", []):
        linhas.append(f"nota: {n}")
    return "\n".join(linhas)


def como_json(achados: list[Finding], meta: dict) -> str:
    return json.dumps({"meta": meta, "pontuacao": pontuacao(achados), "achados": [a.dict() for a in achados]},
                      ensure_ascii=False, indent=2, default=str)


def markdown(achados: list[Finding], meta: dict) -> str:
    falhas, por = _resumo(achados)
    md = [f"# Relatorio de auditoria PostgreSQL",
          "",
          f"- **Servidor:** {meta.get('servidor', '?')}",
          f"- **Data:** {meta.get('quando')}",
          f"- **Pontuacao:** {pontuacao(achados)}/100 "
          f"({', '.join(f'{v} {k.lower()}' for k, v in por.items() if v) or 'nenhuma falha'})",
          "",
          "> Auditoria somente leitura de configuracao. Nao substitui teste de intrusao, revisao de aplicacao "
          "nem teste de restauracao de backup. Mapeamento ISO/IEC 27002:2022 orientativo.",
          "",
          "## Resumo",
          "",
          "| ID | Verificacao | Resultado | Severidade | ISO 27002 |",
          "|---|---|---|---|---|"]
    for a in _ordenar(achados):
        md.append(f"| {a.id} | {a.titulo} | {ROTULO[a.status]} | {a.severidade or '-'} | {', '.join(a.iso) or '-'} |")
    md += ["", "## Achados e recomendacoes", ""]
    for a in _ordenar(falhas):
        md += [f"### {a.id} - {a.titulo} ({a.severidade})", "", f"**Situacao:** {a.detalhe}", "",
               f"**Recomendacao:** {a.recomendacao}", "",
               f"**Controles:** {', '.join(f'{c} {ISO[c]}' for c in a.iso)}", ""]
    nv = [a for a in achados if a.status == "NAO_VERIFICADO"]
    if nv:
        md += ["## Nao verificado", "", *[f"- {a.id} {a.titulo}: {a.detalhe or 'sem permissao ou dado indisponivel'}" for a in nv], ""]
    return "\n".join(md)


def agora() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %z")
