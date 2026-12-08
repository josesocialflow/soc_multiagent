"""Normalización determinista de severidad, veredicto y riesgo.

Centraliza los alias que el LLM puede devolver (por ejemplo ALTO/ALTA o
CRÍTICO/CRITICA) para que las plantillas de email y Telegram no varíen entre
ejecuciones. Es un módulo ligero, apto para la capa de servicio.
"""

from __future__ import annotations

import re
import unicodedata

_ALIAS_SEVERIDAD = {
    "CRITICA": "CRITICA",
    "CRITICO": "CRITICA",
    "CRITICAL": "CRITICA",
    "RIESGO_CRITICO": "CRITICA",
    "ALTA": "ALTA",
    "ALTO": "ALTA",
    "HIGH": "ALTA",
    "RIESGO_ALTO": "ALTA",
    "MEDIA": "MEDIA",
    "MEDIO": "MEDIA",
    "MEDIUM": "MEDIA",
    "RIESGO_MEDIO": "MEDIA",
    "BAJA": "BAJA",
    "BAJO": "BAJA",
    "LOW": "BAJA",
    "RIESGO_BAJO": "BAJA",
}

_ALIAS_VEREDICTO = {
    "VERDADERO_POSITIVO": "VERDADERO_POSITIVO",
    "TRUE_POSITIVE": "VERDADERO_POSITIVO",
    "FALSO_POSITIVO": "FALSO_POSITIVO",
    "FALSE_POSITIVE": "FALSO_POSITIVO",
    "REVISION_MANUAL": "REVISION_MANUAL",
    "MANUAL_REVIEW": "REVISION_MANUAL",
}


def sin_acentos(texto: str) -> str:
    """Elimina diacríticos para comparar etiquetas de forma tolerante."""
    return "".join(
        caracter
        for caracter in unicodedata.normalize("NFKD", texto)
        if not unicodedata.combining(caracter)
    )


def normalizar_token(valor: str | None) -> str:
    """Convierte un valor en un token comparable en mayúsculas."""
    texto = sin_acentos(str(valor or "")).strip().upper()
    return re.sub(r"[\s-]+", "_", texto)


def normalizar_severidad(valor: str | None) -> str | None:
    """Devuelve CRITICA/ALTA/MEDIA/BAJA o ``None`` si no se reconoce."""
    return _ALIAS_SEVERIDAD.get(normalizar_token(valor))


def normalizar_veredicto(valor: str | None) -> str | None:
    """Devuelve el veredicto normalizado o ``None`` si no se reconoce."""
    return _ALIAS_VEREDICTO.get(normalizar_token(valor))


def normalizar_riesgo(
    riesgo: str | None,
    severidad: str | None = None,
) -> str:
    """Normaliza el riesgo organizacional a ALTO/MEDIO/BAJO.

    Si el valor no se reconoce, se deriva de la severidad y, si tampoco es
    posible, se devuelve ``NO DETERMINADO``.
    """
    texto = str(riesgo or "").strip().upper()
    if texto in {"ALTO", "MEDIO", "BAJO"}:
        return texto
    if texto in {"ALTA", "CRITICA", "CRITICO"}:
        return "ALTO"
    if texto == "MEDIA":
        return "MEDIO"
    if texto in {"BAJA", "BAJO"}:
        return "BAJO"

    severidad_normalizada = normalizar_severidad(severidad)
    if severidad_normalizada in {"CRITICA", "ALTA"}:
        return "ALTO"
    if severidad_normalizada == "MEDIA":
        return "MEDIO"
    if severidad_normalizada == "BAJA":
        return "BAJO"
    return "NO DETERMINADO"


__all__ = [
    "normalizar_riesgo",
    "normalizar_severidad",
    "normalizar_token",
    "normalizar_veredicto",
    "sin_acentos",
]
