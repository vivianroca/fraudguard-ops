"""Invariantes de la política de clasificación, verificados caso por caso sobre la semana demo.

No dependen de las cifras exactas: deben cumplirse aunque se recalibren umbrales.
"""
from __future__ import annotations

from fraudguard import config

REGLAS = config.rules()
DURAS = {k for k, v in REGLAS["reglas"].items() if v["dura"]}
UMBRAL_BAJO = REGLAS["modelo_riesgo"]["umbral_bajo"]
CATEGORIAS = {config.CAT_FP, config.CAT_SEGUIMIENTO, config.CAT_FRAUDE}


def test_toda_categoria_es_valida(semana_demo):
    assert set(semana_demo["df"]["categoria"]) <= CATEGORIAS


def test_regla_dura_nunca_se_cierra_como_fp(semana_demo):
    fp = semana_demo["df"].query("categoria == @config.CAT_FP")
    con_dura = fp[fp["reglas"].map(lambda r: bool(DURAS & set(r)))]
    assert con_dura.empty, con_dura[["archivo", "cliente_id", "reglas"]].to_string()


def test_sin_historial_solo_es_fp_con_score_muy_bajo(semana_demo):
    fp = semana_demo["df"].query("categoria == @config.CAT_FP and sin_historial")
    assert fp["score_modelo"].notna().all()
    assert (fp["score_modelo"] <= UMBRAL_BAJO).all(), fp[["cliente_id", "score_modelo"]].to_string()


def test_r07_coincide_con_sin_historial(semana_demo):
    df = semana_demo["df"]
    assert (df["reglas"].map(lambda r: "R07" in r) == df["sin_historial"]).all()


def test_fp_no_se_escala_y_lo_demas_si(semana_demo):
    df = semana_demo["df"]
    assert not df.loc[df["categoria"] == config.CAT_FP, "escalado"].any()
    assert df.loc[df["categoria"] != config.CAT_FP, "escalado"].all()


def test_conteo_del_informe_cuadra_con_los_casos(semana_demo):
    df = semana_demo["df"]
    for c in semana_demo["cortes"]:
        casos = df[df["archivo"] == c["archivo"]]
        assert sum(c["conteo"].values()) == c["n_casos"] == len(casos)
        assert {k: v for k, v in c["conteo"].items() if v} == casos["categoria"].value_counts().to_dict()


def test_dictamen_del_reporte_es_el_mas_grave(semana_demo):
    orden = [config.CAT_FP, config.CAT_SEGUIMIENTO, config.CAT_FRAUDE]
    df = semana_demo["df"]
    for c in semana_demo["cortes"]:
        peor = max(df.loc[df["archivo"] == c["archivo"], "categoria"], key=orden.index)
        assert c["dictamen"] == peor, c["archivo"]


def test_fuente_llm_no_aparece_en_modo_determinista(semana_demo):
    assert "llm" not in set(semana_demo["df"]["fuente"])
