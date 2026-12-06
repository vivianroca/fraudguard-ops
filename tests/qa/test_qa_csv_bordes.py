"""Casos borde del archivo del corte: el sistema debe aceptar variaciones inocuas y rechazar con un
mensaje claro (AgentError) todo lo demás, nunca con una excepción no controlada."""
from __future__ import annotations

import pytest

from qa_helpers import CLI_HIST, CLI_NUEVO, csv_bytes, tx
from fraudguard.agents import AgentError, IngestaAgent
from fraudguard.schemas import IngestaInput


def ingesta(audit, contenido, provenance="hmac_sha256_v1"):
    return IngestaAgent(audit, "qa").run(IngestaInput(nombre_archivo="alerta.csv", contenido_csv=contenido,
                                                      id_provenance=provenance))


FILAS = [tx(1, CLI_HIST, 45, 0), tx(2, CLI_HIST, 55, 10), tx(3, CLI_NUEVO, 70, 20)]


@pytest.mark.parametrize("contenido, mensaje", [
    (b"", "ilegible"),
    (csv_bytes(FILAS).split(b"\n")[0] + b"\n", "no contiene transacciones"),
    (csv_bytes(FILAS).replace(b",", b";"), "faltan columnas"),
    ("id_alerta,corte,transaction_id,fecha_hora,cliente_id,monto,producto\n"
     "ALR-QA-0900,09:00,1,2018-04-02 08:00:00,1111111111111111,10,Ñandú\n".encode("latin-1"), "ilegible"),
])
def test_archivo_invalido_se_rechaza_con_mensaje(audit, contenido, mensaje):
    with pytest.raises(AgentError, match=mensaje):
        ingesta(audit, contenido)


def test_csv_con_bom_utf8_se_acepta(audit):
    """Excel guarda 'CSV UTF-8' con BOM; el encabezado id_alerta no debe perderse."""
    ing = ingesta(audit, b"\xef\xbb\xbf" + csv_bytes(FILAS))
    assert ing.n_transacciones == 3


def test_transacciones_duplicadas_se_cuentan_una_vez(audit):
    ing = ingesta(audit, csv_bytes(FILAS + [FILAS[0]]))
    assert ing.n_transacciones == 3
    assert sum(c.n_tx for c in ing.casos) == 3


def test_monto_negativo_aislado_se_descarta(audit):
    filas = [tx(i, CLI_HIST, 50, i % 60) for i in range(40)]
    filas[0]["monto"] = -500
    ing = ingesta(audit, csv_bytes(filas))
    assert ing.n_transacciones == 39
    assert all(t.monto >= 0 for c in ing.casos for t in c.transacciones)


def test_ids_hexadecimales_con_forma_numerica_no_se_corrompen(audit):
    """'1234e567...' se leería como número sin dtype=str; el ID debe llegar intacto."""
    cid = "1234e56789abcdef"
    ing = ingesta(audit, csv_bytes([tx(1, cid), tx(2, cid, minuto=5)]))
    assert ing.casos[0].cliente_id == cid


def test_mismo_archivo_da_el_mismo_seudonimo(audit, sal_hmac):
    """Con id_provenance='raw' el HMAC debe ser determinista para cruzar con el historial."""
    a = ingesta(audit, csv_bytes(FILAS), provenance="raw")
    b = ingesta(audit, csv_bytes(FILAS), provenance="raw")
    assert [c.cliente_id for c in a.casos] == [c.cliente_id for c in b.casos]
    assert all(len(c.cliente_id) == 64 for c in a.casos)
    assert CLI_HIST not in {c.cliente_id for c in a.casos}
