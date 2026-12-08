"""Análisis de IOCs con VirusTotal y clasificación determinista."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

import vt
from langchain_core.tools import tool

from config import config

from .cache import TTLCache
from .ioc import detectar_tipo, es_hash, limpiar_borde, normalizar_ioc

_CACHE = TTLCache(ttl_seconds=3600, max_entries=256)
_TIMEOUT = 20


def _clasificar_threat(malicious: int, suspicious: int) -> str:
    """Clasifica el IOC con umbrales fijos (la decisión NO la toma el LLM)."""
    if malicious > 5:
        return "MALICIOSO"
    elif malicious > 0 or suspicious > 3:
        return "SOSPECHOSO"
    else:
        return "LIMPIO"


def _entero(valor: object) -> int:
    try:
        return int(valor)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _formatear_fecha(timestamp: object) -> str:
    """Convierte la fecha epoch de VirusTotal a texto legible."""
    if isinstance(timestamp, (int, float)):
        return datetime.fromtimestamp(timestamp, tz=UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
    return "desconocida"


def _extraer_stats(analysis: object) -> dict:
    """Extrae los contadores de ``last_analysis_stats`` de forma defensiva."""
    raw_stats = getattr(analysis, "last_analysis_stats", None) or {}
    if not isinstance(raw_stats, dict):
        raw_stats = {}

    malicious = _entero(raw_stats.get("malicious"))
    suspicious = _entero(raw_stats.get("suspicious"))
    harmless = _entero(raw_stats.get("harmless"))
    undetected = _entero(raw_stats.get("undetected"))
    total = sum(
        _entero(valor)
        for valor in raw_stats.values()
        if isinstance(valor, (int, float)) and not isinstance(valor, bool)
    )

    return {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "total": total,
        "last_analysis": _formatear_fecha(
            getattr(analysis, "last_analysis_date", None)
        ),
    }


def _formatear_resultado(
    indicator: str,
    indicator_type: str,
    stats: dict,
    from_cache: bool,
) -> str:
    """Construye una respuesta estable en formato ``clave: valor``."""
    if stats.get("sin_datos"):
        return (
            "ANALISIS VIRUSTOTAL\n"
            f"Indicador: {indicator}\n"
            f"Tipo: {indicator_type}\n"
            "Resultado: sin datos previos en VirusTotal (no hay análisis registrado).\n"
            f"Fuente: {'cache local' if from_cache else 'VirusTotal API'}"
        )

    malicious = _entero(stats.get("malicious"))
    suspicious = _entero(stats.get("suspicious"))
    total = _entero(stats.get("total"))
    threat_level = _clasificar_threat(malicious, suspicious)

    return (
        "ANALISIS VIRUSTOTAL\n"
        f"Indicador: {indicator}\n"
        f"Tipo: {indicator_type}\n"
        f"Detecciones maliciosas: {malicious}/{total}\n"
        f"Detecciones sospechosas: {suspicious}/{total}\n"
        f"Detecciones inocuas: {_entero(stats.get('harmless'))}/{total}\n"
        f"Detecciones sin veredicto: {_entero(stats.get('undetected'))}/{total}\n"
        f"Clasificacion: {threat_level}\n"
        f"Ultimo analisis: {stats.get('last_analysis', 'desconocida')}\n"
        f"Fuente: {'cache local' if from_cache else 'VirusTotal API'}"
    )


@tool
def virustotal_checker(
    indicator: str,
    indicator_type: Literal["ip", "domain", "url", "hash"] | None = None,
) -> str:
    """Analiza un IOC con VirusTotal y devuelve su clasificación.

    Úsala para validar si una IP, dominio, URL o hash observado en una alerta
    es realmente malicioso. La clasificación se calcula con umbrales fijos, no
    con criterio del LLM:
      - MALICIOSO: más de 5 motores lo marcan como malicioso.
      - SOSPECHOSO: algún motor lo marca como malicioso o más de 3 como
        sospechoso.
      - LIMPIO: el resto de casos.

    Args:
        indicator: IP, dominio, URL o hash (MD5/SHA1/SHA256) a analizar.
        indicator_type: Tipo de IOC. Si se omite, se detecta automáticamente.

    Returns:
        Informe en texto con detecciones, clasificación y fecha del análisis,
        o un mensaje que empieza por "ERROR:" si no se pudo consultar.
    """
    indicator = limpiar_borde(indicator or "")
    if not indicator:
        return "ERROR: el indicador no puede estar vacío."

    tipo = indicator_type.strip().lower() if indicator_type else detectar_tipo(indicator)
    if tipo not in {"ip", "domain", "url", "hash"}:
        return "ERROR: no se pudo detectar el tipo de IOC (ip, domain, url o hash)."

    if tipo == "hash" and not es_hash(indicator):
        return (
            "ERROR: hash inválido. Debe tener 32 (MD5), 40 (SHA1) "
            "o 64 (SHA256) caracteres hexadecimales."
        )

    indicator = normalizar_ioc(indicator, tipo)
    cache_key = ("virustotal", tipo, indicator.lower())

    cached = _CACHE.get(cache_key)
    if cached is not None:
        return _formatear_resultado(indicator, tipo, cached, from_cache=True)

    try:
        with vt.Client(config.VIRUSTOTAL_API_KEY or "", timeout=_TIMEOUT) as client:
            if tipo == "ip":
                analysis = client.get_object(f"/ip-addresses/{indicator}")
            elif tipo == "domain":
                analysis = client.get_object(f"/domains/{indicator}")
            elif tipo == "url":
                url_id = vt.url_id(indicator)
                analysis = client.get_object(f"/urls/{url_id}")
            else:  # tipo == "hash"
                analysis = client.get_object(f"/files/{indicator}")

        stats = _extraer_stats(analysis)
        _CACHE.set(cache_key, stats)
        return _formatear_resultado(indicator, tipo, stats, from_cache=False)

    except vt.error.APIError as exc:
        if getattr(exc, "code", "") == "NotFoundError":
            # No hay análisis previo. No lanzamos un escaneo automático para
            # no consumir cuota adicional.
            stats = {"sin_datos": True}
            _CACHE.set(cache_key, stats)
            return _formatear_resultado(indicator, tipo, stats, from_cache=False)
        return f"ERROR VirusTotal ({tipo}): {exc}"

    except Exception as exc:  # noqa: BLE001 - una tool nunca debe romper al agente
        return f"ERROR VirusTotal ({tipo}): {exc}"
