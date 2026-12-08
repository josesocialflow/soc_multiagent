"""Formateo determinista de fechas de alerta.

Este módulo es deliberadamente ligero: lo usan tanto las tools como la capa de
servicio/API, y no debe importar LangChain ni el paquete ``tools``.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

FORMATO_FECHA_ALERTA = "%d/%m/%Y %H:%M UTC"

_PATRON_INCIDENT_ID = re.compile(
    r"^SOC-(?P<fecha>\d{8})-(?P<hora>\d{6})-(?P<hex>[0-9a-fA-F]{8})$"
)


def ahora_utc() -> datetime:
    """Devuelve el instante actual en UTC."""
    return datetime.now(UTC)


def _normalizar_zona(momento: datetime) -> datetime:
    """Convierte a UTC solo si el datetime trae zona horaria."""
    if momento.tzinfo is not None:
        return momento.astimezone(UTC)
    return momento


def formatear_fecha_alerta(momento: datetime | None = None) -> str:
    """Formatea una fecha en formato español y UTC."""
    return _normalizar_zona(momento or ahora_utc()).strftime(
        FORMATO_FECHA_ALERTA
    )


def fecha_iso(momento: datetime | None = None) -> str:
    """Devuelve la fecha en ISO 8601 con zona UTC."""
    return _normalizar_zona(momento or ahora_utc()).isoformat(
        timespec="seconds"
    )


def fecha_desde_incident_id(incident_id: str | None) -> datetime | None:
    """Extrae la fecha UTC codificada en un ID ``SOC-YYYYMMDD-HHMMSS-...``.

    Devuelve ``None`` si el ID no sigue el formato esperado. Esto permite
    derivar la fecha de la alerta sin depender de estado global, algo esencial
    cuando se procesan varias alertas en paralelo.
    """
    coincidencia = _PATRON_INCIDENT_ID.match((incident_id or "").strip())
    if coincidencia is None:
        return None

    texto = f"{coincidencia.group('fecha')}{coincidencia.group('hora')}"
    try:
        return datetime.strptime(texto, "%Y%m%d%H%M%S").replace(
            tzinfo=UTC
        )
    except ValueError:
        return None


def fecha_alerta_desde_incident_id(incident_id: str | None) -> str | None:
    """Devuelve la fecha de alerta formateada a partir del ID, si es posible."""
    fecha = fecha_desde_incident_id(incident_id)
    return formatear_fecha_alerta(fecha) if fecha is not None else None


__all__ = [
    "FORMATO_FECHA_ALERTA",
    "ahora_utc",
    "fecha_alerta_desde_incident_id",
    "fecha_desde_incident_id",
    "fecha_iso",
    "formatear_fecha_alerta",
]
