"""Generación de identificadores de incidente.

Módulo ligero para que la API pueda crear IDs sin importar el stack de agentes.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4


def normalizar_incident_id(valor: str | None) -> str:
    """Normaliza un ID recibido del exterior (sin saltos de línea)."""
    return " ".join(str(valor or "").split())


def generar_incident_id(ahora: datetime | None = None) -> str:
    """Genera un identificador único y legible para un incidente.

    Formato: ``SOC-YYYYMMDD-HHMMSS-XXXXXXXX`` (UTC + 8 hex). La marca temporal
    permite reconstruir después la fecha de la alerta sin estado global.
    """
    momento = ahora or datetime.now(UTC)
    return f"SOC-{momento:%Y%m%d-%H%M%S}-{uuid4().hex[:8]}"


__all__ = ["generar_incident_id", "normalizar_incident_id"]
