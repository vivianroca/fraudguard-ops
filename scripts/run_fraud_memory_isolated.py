"""Run the F15 validation on temporary pgvector/PostgreSQL and MLflow resources only.

Requires Docker Desktop and an already installed project virtualenv. It creates no host port
reservation beyond Docker's ephemeral loopback mapping and removes all resources in a finally block.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "pgvector/pgvector:pg16-bookworm"


def run(command, *, env=None, timeout=1800, capture=True):
    return subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=capture,
                          timeout=timeout, check=False)


def wait_http(url, process=None, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process and process.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def main():
    if os.environ.get("FRAUDGUARD_F15_ISOLATED_RUN") != "yes":
        raise SystemExit("Set FRAUDGUARD_F15_ISOLATED_RUN=yes to opt into ephemeral validation")
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("Run with Python 3.12")
    image_was_present = run(["docker", "image", "inspect", IMAGE]).returncode == 0
    container = "fraudguard-f15-pg-" + secrets.token_hex(5)
    pg_process = mlflow_process = None
    with tempfile.TemporaryDirectory(prefix="fraudguard-f15-") as temp:
        temp_path = Path(temp)
        env_file = temp_path / "postgres.env"
        password = secrets.token_urlsafe(32)
        env_file.write_text("POSTGRES_DB=fraudguard_rag\nPOSTGRES_USER=rag_validation\n"
                            f"POSTGRES_PASSWORD={password}\n", encoding="utf-8")
        env_file.chmod(0o600)
        start_pg = run(["docker", "run", "--rm", "--detach", "--name", container,
            "--env-file", str(env_file), "--publish", "127.0.0.1::5432", IMAGE])
        if start_pg.returncode != 0:
            raise SystemExit("Temporary PostgreSQL could not start (Docker error suppressed)")
        mapping = run(["docker", "port", container, "5432/tcp"])
        if mapping.returncode != 0:
            run(["docker", "rm", "--force", container])
            raise SystemExit("Temporary PostgreSQL port mapping unavailable")
        port = mapping.stdout.strip().rsplit(":", 1)[-1]
        user = urllib.parse.quote("rag_validation", safe="")
        secret = urllib.parse.quote(password, safe="")
        database_url = f"postgresql+psycopg://{user}:{secret}@127.0.0.1:{port}/fraudguard_rag"
        base_env = {**os.environ, "FRAUDGUARD_RAG_DATABASE_URL": database_url,
            "FRAUDGUARD_RAG_ENABLED": "on", "FRAUDGUARD_RAG_ALLOW_ISOLATED_VALIDATION": "yes",
            "FRAUDGUARD_RAG_STRATEGY": "lexical",
            "FRAUDGUARD_RAG_MODEL_CACHE": "/private/tmp/f15-model-cache",
            "FRAUDGUARD_RAG_ALLOWED_SOURCES": "config/rules.json,knowledge/fraud_memory",
            "FRAUDGUARD_RAG_MIN_SEMANTIC_SCORE": "0.42",
            "FRAUDGUARD_RAG_MIN_LEXICAL_SCORE": "0.20",
            "PYTHONPATH": str(ROOT / "src") + os.pathsep + str(ROOT),
            "PYTHONDONTWRITEBYTECODE": "1", "FRAUDGUARD_LLM": "off",
            "FRAUDGUARD_INVESTIGATOR_ENABLED": "off", "FRAUDGUARD_DNA_ENABLED": "off",
            "FRAUDGUARD_NETWORK_ENABLED": "off", "OPENROUTER_API_KEY": "",
            "FRAUDGUARD_DB_URL": f"sqlite:///{temp_path / 'fraudguard-audit.sqlite'}",
            "FRAUDGUARD_DATA_DIR": str(ROOT / "demo" / "data"),
            "FRAUDGUARD_TEST_POSTGRES": "0",
            "FRAUDGUARD_API_TOKEN_ANALISTA": "synthetic-f15-analyst-token",
            "FRAUDGUARD_API_TOKEN_ADMIN": "synthetic-f15-admin-token",
            "FRAUDGUARD_API_TOKEN_AIRFLOW": "synthetic-f15-airflow-token",
            "FRAUDGUARD_AUDIT_DB": str(temp_path / "audit.sqlite")}

        mlflow_port_socket = socket.socket()
        mlflow_port_socket.bind(("127.0.0.1", 0))
        mlflow_port = mlflow_port_socket.getsockname()[1]
        mlflow_port_socket.close()
        tracking_uri = f"http://127.0.0.1:{mlflow_port}"
        mlflow_log = (temp_path / "mlflow.log").open("w", encoding="utf-8")
        mlflow_process = subprocess.Popen([sys.executable, "-m", "mlflow", "server",
            "--backend-store-uri", f"sqlite:///{temp_path / 'mlflow.db'}",
            "--artifacts-destination", str(temp_path / "artifacts"),
            "--host", "127.0.0.1", "--port", str(mlflow_port), "--workers", "1",
            "--allowed-hosts", f"localhost,localhost:{mlflow_port},127.0.0.1,127.0.0.1:{mlflow_port}"],
            cwd=ROOT, env=base_env, stdout=mlflow_log, stderr=mlflow_log)
        base_env.update({"MLFLOW_TRACKING_URI": tracking_uri,
                         "FRAUDGUARD_MLFLOW_EXPERIMENTO": "fraudguard-rag-f15-validation"})

        try:
            if not wait_http(tracking_uri + "/health", mlflow_process):
                raise SystemExit("Temporary MLflow unavailable (service log suppressed)")
            for _ in range(60):
                probe = run([sys.executable, "-c", "import psycopg,os; psycopg.connect(os.environ['FRAUDGUARD_RAG_DATABASE_URL'].replace('+psycopg','')).close()"], env=base_env)
                if probe.returncode == 0:
                    break
                time.sleep(0.5)
            else:
                raise SystemExit("Temporary PostgreSQL readiness failed")
            for _ in range(2):
                migration = run([sys.executable, "scripts/migrate_fraud_memory.py"], env=base_env)
                if migration.returncode != 0:
                    raise SystemExit("Fraud Memory migration failed on temporary PostgreSQL")

            integration = run([sys.executable, "scripts/validate_fraud_memory_integration.py"], env=base_env)
            if integration.returncode != 0:
                raise SystemExit("Fraud Memory integration validation failed (details saved by test log)")
            benchmark = run([sys.executable, "scripts/evaluate_fraud_memory.py"], env=base_env)
            if benchmark.returncode != 0:
                raise SystemExit("RAG evaluation benchmark failed")

            regression_env = {**base_env, "FRAUDGUARD_RAG_ENABLED": "off",
                "FRAUDGUARD_LLM_MAX_CALLS_PER_RUN": "6",
                "FRAUDGUARD_LLM_MAX_HTTP_REQUESTS_PER_RUN": "6",
                "FRAUDGUARD_LLM_MAX_RETRIES": "1",
                "FRAUDGUARD_LLM_MAX_CONCURRENCY": "4",
                "FRAUDGUARD_LLM_MAX_INPUT_BYTES_UTF8": "10000",
                "FRAUDGUARD_LLM_MAX_OUTPUT_TOKENS": "1200",
                "FRAUDGUARD_LLM_MAX_CASES_PER_RUN": "100",
                "FRAUDGUARD_LLM_TOTAL_TIMEOUT_S": "120"}
            junit = temp_path / "pytest.xml"
            suite = run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                f"--junitxml={junit}"], env=regression_env, timeout=2400)
            test_log = temp_path / "pytest.txt"
            test_log.write_text(suite.stdout + "\n" + suite.stderr, encoding="utf-8")
            summary = suite.stdout.strip().splitlines()[-1] if suite.stdout.strip() else "no_pytest_summary"
            result = {"integration_exit_code": integration.returncode,
                "benchmark_exit_code": benchmark.returncode, "pytest_exit_code": suite.returncode,
                "pytest_summary": summary,
                "integration": json.loads(integration.stdout.strip().splitlines()[-1]),
                "benchmark_summary": json.loads(benchmark.stdout.strip().splitlines()[-1])}
            print(json.dumps(result, ensure_ascii=False))
            if suite.returncode != 0:
                raise SystemExit(1)
        finally:
            if mlflow_process and mlflow_process.poll() is None:
                mlflow_process.terminate()
                try:
                    mlflow_process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    mlflow_process.kill()
                    mlflow_process.wait(timeout=5)
            mlflow_log.close()
            run(["docker", "rm", "--force", container])
            if not image_was_present:
                run(["docker", "image", "rm", IMAGE])


if __name__ == "__main__":
    main()
