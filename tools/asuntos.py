"""Construcción determinista de asuntos y cabeceras de alertas.

El texto lo genera el código, no el LLM, para que no varíe entre ejecuciones.
La normalización de alias vive en ``normalizacion.py`` para poder reutilizarla
desde la API sin cargar el paquete de tools.
"""

from __future__ import annotations

from normalizacion import normalizar_severidad, normalizar_veredicto

_ASUNTOS_SEVERIDAD = {
    "CRITICA": "🚨 CRÍTICO - {tipo} - {id} - Acción inmediata",
    "ALTA": "⚠️ ALTO - {tipo} - {id} - Respuesta en 2h",
    "MEDIA": "📋 MEDIO - {tipo} - {id} - Respuesta en 24h",
    "BAJA": "ℹ️ BAJO - {tipo} - {id} - Para revisión",
}


def _limpiar(valor: str | None, max_len: int) -> str:
    texto = " ".join(str(valor or "").split())
    return texto[:max_len] or "no indicado"


def construir_asunto_alerta(
    severidad: str | None,
    tipo: str | None,
    incident_id: str | None,
) -> str:
    """Devuelve el asunto exacto según la severidad.

    Acepta sinónimos como ALTO/ALTA, CRITICO/CRITICA, etc. para evitar fallos
    cuando el LLM confunde la severidad con el riesgo organizacional. Si la
    severidad no se reconoce, devuelve un asunto genérico que lo indica.
    """
    tipo_limpio = _limpiar(tipo, 80)
    id_limpio = _limpiar(incident_id, 120)
    severidad_normalizada = normalizar_severidad(severidad)
    plantilla = _ASUNTOS_SEVERIDAD.get(severidad_normalizada or "")

    if plantilla is None:
        return f"ℹ️ INFO - {tipo_limpio} - {id_limpio} - Severidad no indicada"

    return plantilla.format(tipo=tipo_limpio, id=id_limpio)


def construir_cabecera_telegram(
    veredicto: str | None,
    severidad: str | None,
    tipo: str | None,
    incident_id: str | None,
) -> str:
    """Devuelve la cabecera exacta para Telegram según veredicto y severidad."""
    veredicto_normalizado = normalizar_veredicto(veredicto)
    id_limpio = _limpiar(incident_id, 120)

    if veredicto_normalizado == "FALSO_POSITIVO":
        return f"✅ INFO - Falso positivo - {id_limpio}"
    if veredicto_normalizado == "REVISION_MANUAL":
        return f"🔎 REVISIÓN - {id_limpio}"
    if veredicto_normalizado == "VERDADERO_POSITIVO":
        return construir_asunto_alerta(severidad, tipo, incident_id)

    # Veredicto ausente o desconocido: se envía como revisión manual.
    return f"🔎 REVISIÓN - {id_limpio}"


__all__ = [
    "construir_asunto_alerta",
    "construir_cabecera_telegram",
    "normalizar_severidad",
    "normalizar_veredicto",
]
