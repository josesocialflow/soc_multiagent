"""Persistencia SQLite de incidentes.

Diseño pensado para concurrencia:

- Cada operación abre su propia conexión (``sqlite3`` no comparte conexiones
  entre hilos).
- Se activa WAL y ``busy_timeout`` para permitir lecturas mientras se escribe.
- La clave primaria ``incident_id`` y el estado ``en_cola``/``en_proceso``
  garantizan que una misma alerta no se procese dos veces aunque lleguen
  peticiones duplicadas.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from soc_schemas import IncidentResult

_STALE_SECONDS = 900


def ruta_db() -> Path:
    """Ruta de la base de datos, configurable con ``SOC_DB_PATH``."""
    valor = os.getenv("SOC_DB_PATH")
    if valor:
        return Path(valor).expanduser().resolve()
    return Path(__file__).with_name("incidents.db")


def _ahora_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@contextmanager
def _conexion() -> Iterator[sqlite3.Connection]:
    conexion = sqlite3.connect(ruta_db(), timeout=30)
    try:
        conexion.row_factory = sqlite3.Row
        conexion.execute("PRAGMA journal_mode=WAL")
        conexion.execute("PRAGMA busy_timeout=30000")
        conexion.execute("PRAGMA synchronous=NORMAL")
        yield conexion
        conexion.commit()
    except Exception:
        conexion.rollback()
        raise
    finally:
        conexion.close()


def init_db() -> None:
    """Crea la base de datos y migra columnas si es necesario."""
    ruta = ruta_db()
    ruta.parent.mkdir(parents=True, exist_ok=True)

    with _conexion() as conexion:
        conexion.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                estado TEXT NOT NULL,
                alerta TEXT NOT NULL,
                resultado TEXT,
                error TEXT,
                veredicto TEXT,
                severidad TEXT,
                riesgo TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        columnas = {
            fila["name"]
            for fila in conexion.execute("PRAGMA table_info(incidents)")
        }
        for columna in ("veredicto", "severidad", "riesgo"):
            if columna not in columnas:
                conexion.execute(
                    f"ALTER TABLE incidents ADD COLUMN {columna} TEXT"
                )
        conexion.execute(
            "CREATE INDEX IF NOT EXISTS idx_incidents_created "
            "ON incidents(created_at DESC)"
        )


def crear_incidente(incident_id: str, alerta: str) -> bool:
    """Inserta un incidente pendiente.

    Returns:
        ``True`` si se creó; ``False`` si ya existía (petición duplicada).
    """
    ahora = _ahora_iso()
    with _conexion() as conexion:
        cursor = conexion.execute(
            """
            INSERT OR IGNORE INTO incidents
                (incident_id, estado, alerta, created_at, updated_at)
            VALUES (?, 'en_cola', ?, ?, ?)
            """,
            (incident_id, alerta, ahora, ahora),
        )
        return cursor.rowcount == 1


def reclamar_incidente(
    incident_id: str,
    stale_seconds: int = _STALE_SECONDS,
) -> bool:
    """Marca un incidente en cola como ``en_proceso`` de forma atómica.

    Solo una ejecución puede reclamarlo. También recupera incidentes atascados
    en ``en_proceso`` si superaron ``stale_seconds``.
    """
    ahora = datetime.now(UTC)
    limite = (ahora - timedelta(seconds=stale_seconds)).isoformat(
        timespec="seconds"
    )
    with _conexion() as conexion:
        cursor = conexion.execute(
            """
            UPDATE incidents
               SET estado = 'en_proceso', updated_at = ?
             WHERE incident_id = ?
               AND (
                    estado = 'en_cola'
                    OR (estado = 'en_proceso' AND updated_at < ?)
               )
            """,
            (ahora.isoformat(timespec="seconds"), incident_id, limite),
        )
        return cursor.rowcount == 1


def reactivar_incidente(
    incident_id: str,
    stale_seconds: int = _STALE_SECONDS,
) -> bool:
    """Devuelve a la cola un incidente atascado en ``en_proceso``.

    Solo actúa si superó ``stale_seconds``, para no duplicar un análisis que
    sigue vivo.
    """
    ahora = datetime.now(UTC)
    limite = (ahora - timedelta(seconds=stale_seconds)).isoformat(
        timespec="seconds"
    )
    with _conexion() as conexion:
        cursor = conexion.execute(
            """
            UPDATE incidents
               SET estado = 'en_cola', updated_at = ?
             WHERE incident_id = ?
               AND estado = 'en_proceso'
               AND updated_at < ?
            """,
            (ahora.isoformat(timespec="seconds"), incident_id, limite),
        )
        return cursor.rowcount == 1


def guardar_resultado(
    incident_id: str,
    resultado: IncidentResult,
    estado: str | None = None,
) -> None:
    """Persiste el resultado final y actualiza los campos de resumen."""
    payload = resultado.model_dump(mode="json")
    veredicto = resultado.triaje.veredicto
    severidad = (
        resultado.analisis.severidad if resultado.analisis else "NO APLICA"
    )
    riesgo = resultado.analisis.riesgo if resultado.analisis else "NO APLICA"
    estado_final = estado or resultado.estado

    with _conexion() as conexion:
        conexion.execute(
            """
            UPDATE incidents
               SET estado = ?, resultado = ?, error = NULL,
                   veredicto = ?, severidad = ?, riesgo = ?, updated_at = ?
             WHERE incident_id = ?
            """,
            (
                estado_final,
                json.dumps(payload, ensure_ascii=False),
                veredicto,
                severidad,
                riesgo,
                _ahora_iso(),
                incident_id,
            ),
        )


def guardar_error(incident_id: str, error: str) -> None:
    """Marca un incidente como fallido conservando lo que hubiera."""
    with _conexion() as conexion:
        conexion.execute(
            """
            UPDATE incidents
               SET estado = 'error', error = ?, updated_at = ?
             WHERE incident_id = ?
            """,
            (error, _ahora_iso(), incident_id),
        )


def obtener_incidente(incident_id: str) -> dict | None:
    """Devuelve un incidente con el resultado ya deserializado."""
    with _conexion() as conexion:
        fila = conexion.execute(
            "SELECT * FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()

    if fila is None:
        return None

    registro = dict(fila)
    registro["resultado"] = (
        json.loads(registro["resultado"])
        if registro.get("resultado")
        else None
    )
    return registro


def listar_incidentes(limit: int = 50, offset: int = 0) -> list[dict]:
    """Lista incidentes de más reciente a más antiguo."""
    with _conexion() as conexion:
        filas = conexion.execute(
            """
            SELECT incident_id, estado, veredicto, severidad, riesgo,
                   created_at, updated_at
              FROM incidents
             ORDER BY created_at DESC, incident_id DESC
             LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()
    return [dict(fila) for fila in filas]


__all__ = [
    "crear_incidente",
    "guardar_error",
    "guardar_resultado",
    "init_db",
    "listar_incidentes",
    "obtener_incidente",
    "reactivar_incidente",
    "reclamar_incidente",
    "ruta_db",
]
