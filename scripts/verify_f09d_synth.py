"""Read-only verification for F09-D persisted artifacts.

The previous auxiliary check treated ClasificadorOutput as if it contained the
Synthesizer report. The classifier contract only exposes ``dictamenes``; the
report belongs to InformeEjecutivo and is persisted on ``ejecuciones``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from sqlalchemy import select

from fraudguard.audit import AuditLog, casos, ejecuciones


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-run", default="2fb32ed1eef8")
    parser.add_argument("--synth-run", default="876e7e14f17c")
    parser.add_argument("--report", type=Path, default=Path("informes/reporte_sintetico_f09d.md"))
    args = parser.parse_args()

    audit = AuditLog()
    with audit.engine.connect() as conn:
        source = conn.execute(select(ejecuciones).where(
            ejecuciones.c.run_id == args.source_run)).mappings().one()
        source_cases = conn.execute(select(casos).where(
            casos.c.run_id == args.source_run)).mappings().all()
        result = conn.execute(select(ejecuciones).where(
            ejecuciones.c.run_id == args.synth_run)).mappings().one()

    markdown = result["informe_markdown"] or ""
    report_text = args.report.read_text(encoding="utf-8") if args.report.is_file() else None
    source_category = source_cases[0]["categoria"] if len(source_cases) == 1 else None
    checks = {
        "source_run_completed": source["estado"] == "completado",
        "source_has_one_case": len(source_cases) == 1,
        "synth_run_completed": result["estado"] == "completado",
        "synth_report_persisted": bool(markdown),
        "synth_report_matches_file": report_text == markdown + "\n" if report_text is not None else False,
        "classifier_decision_preserved": result["dictamen_reporte"] == source_category,
    }
    print(json.dumps({
        "source_run_id": args.source_run,
        "synth_run_id": args.synth_run,
        "source_classifier_category": source_category,
        "synth_report_category": result["dictamen_reporte"],
        "report_sha256": hashlib.sha256(markdown.encode()).hexdigest() if markdown else None,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
    }, ensure_ascii=False))
    if not all(checks.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
