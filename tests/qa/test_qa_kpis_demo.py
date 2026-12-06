"""Regresión de los KPIs reportados en el Documento Final (Sección 5, semana demo 23-27/11/2026).

Si un cambio en reglas, umbrales o agentes mueve alguna de estas cifras, la prueba falla y obliga a
actualizar el documento (o a revisar el cambio). Modo determinista: LLM apagado.
"""
from __future__ import annotations

from fraudguard import config

FP, SEG, PF = config.CAT_FP, config.CAT_SEGUIMIENTO, config.CAT_FRAUDE


def test_corre_en_modo_demo_sin_llm(semana_demo):
    assert semana_demo["demo"] is True
    assert len(semana_demo["cortes"]) == 15
    assert not any(c["llm"] for c in semana_demo["cortes"])


def test_volumen_de_la_semana(semana_demo):
    df = semana_demo["df"]
    assert len(df) == 627, "casos de la semana (Documento Final, Sección 5)"
    assert (df["tipo"] == "desconocido").sum() == 0, "todo caso debe mapear a un cliente del generador"
    assert (df["tipo"] == "fraude").sum() == 40


def test_recall_100_ningun_fraude_cerrado_como_fp(semana_demo):
    df = semana_demo["df"]
    fraudes = df[df["tipo"] == "fraude"]
    assert (fraudes["categoria"] == FP).sum() == 0
    assert (fraudes["categoria"] == SEG).sum() == 25
    assert (fraudes["categoria"] == PF).sum() == 15


def test_precision_de_posible_fraude(semana_demo):
    pf = semana_demo["df"].query("categoria == @PF")
    assert len(pf) == 15 and (pf["tipo"] == "fraude").all()


def test_falsos_positivos_cerrados_sin_analista(semana_demo):
    df = semana_demo["df"]
    legit = df[df["tipo"] != "fraude"]
    con_hist = legit[~legit["sin_historial"]]
    sin_hist = legit[legit["sin_historial"]]
    assert len(legit) == 587 and (legit["categoria"] == FP).sum() == 261          # 44.5 %
    assert len(con_hist) == 318 and (con_hist["categoria"] == FP).sum() == 259    # 81.5 %
    assert len(sin_hist) == 269 and (sin_hist["categoria"] == FP).sum() == 2      # 0.7 %


def test_casos_escalados_al_analista(semana_demo):
    assert int(semana_demo["df"]["escalado"].sum()) == 366


def test_meta_de_latencia_menor_a_dos_minutos(semana_demo):
    # Meta de la propuesta: < 2 min por alerta. Holgura amplia para que no falle por la máquina.
    assert max(c["latencia_s"] for c in semana_demo["cortes"]) < 120
