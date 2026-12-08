"""Reputación de direcciones IP con AbuseIPDB."""

from __future__ import annotations

import requests
from langchain_core.tools import tool

from config import config

from .cache import TTLCache
from .ioc import es_ip, limpiar_borde, normalizar_ioc

_API_URL = "https://api.abuseipdb.com/api/v2/check"
_CACHE = TTLCache(ttl_seconds=3600, max_entries=256)
_TIMEOUT = 10


def _entero(valor: object) -> int:
    try:
        return int(valor)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _clasificar(score: int) -> str:
    """Clasificación determinista a partir del score de abuso (0-100)."""
    if score >= 75:
        return "MALICIOSO"
    if score >= 25:
        return "SOSPECHOSO"
    return "LIMPIO"


def _formatear(ip: str, data: dict, from_cache: bool) -> str:
    score = _entero(data.get("abuseConfidenceScore"))
    total = _entero(data.get("totalReports"))
    usuarios = _entero(data.get("numDistinctUsers"))
    clasificacion = _clasificar(score)
    lista_blanca = data.get("isWhitelisted")
    lista_blanca_texto = (
        "si" if lista_blanca is True else "no" if lista_blanca is False else "desconocido"
    )

    return (
        "ANALISIS ABUSEIPDB\n"
        f"IP: {ip}\n"
        f"Score de abuso: {score}/100\n"
        f"Reportes: {total}\n"
        f"Usuarios distintos: {usuarios}\n"
        f"Ultimo reporte: {data.get('lastReportedAt') or 'nunca'}\n"
        f"Pais: {data.get('countryCode') or 'desconocido'}\n"
        f"ISP: {data.get('isp') or 'desconocido'}\n"
        f"Dominio: {data.get('domain') or 'desconocido'}\n"
        f"Tipo de uso: {data.get('usageType') or 'desconocido'}\n"
        f"En lista blanca: {lista_blanca_texto}\n"
        f"Clasificacion: {clasificacion}\n"
        f"Fuente: {'cache local' if from_cache else 'AbuseIPDB API'}"
    )


@tool
def consultar_abuseipdb(ip: str) -> str:
    """Consulta la reputación de una dirección IP en AbuseIPDB.

    Devuelve el score de abuso (0-100), número de reportes, usuarios distintos,
    país, ISP y tipo de uso. La clasificación es determinista:
      - MALICIOSO: score >= 75.
      - SOSPECHOSO: score >= 25.
      - LIMPIO: score < 25.

    AbuseIPDB solo analiza direcciones IP, no dominios, URLs ni hashes.

    Args:
        ip: Dirección IPv4 o IPv6 a consultar.

    Returns:
        Informe de reputación o un mensaje que empieza por "ERROR:".
    """
    ip = limpiar_borde(ip or "")
    if not es_ip(ip):
        return "ERROR: AbuseIPDB solo analiza direcciones IP válidas."

    ip = normalizar_ioc(ip, "ip")
    api_key = config.ABUSEIPDB_API_KEY
    if not api_key:
        return "ERROR: ABUSEIPDB_API_KEY no configurada."

    cache_key = ("abuseipdb", ip)
    cached = _CACHE.get(cache_key)
    if cached is not None:
        return _formatear(ip, cached, from_cache=True)

    try:
        respuesta = requests.get(
            _API_URL,
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=_TIMEOUT,
        )
    except requests.RequestException as exc:
        return f"ERROR AbuseIPDB: no se pudo conectar ({exc})."

    if respuesta.status_code == 401:
        return "ERROR AbuseIPDB: clave de API no válida."
    if respuesta.status_code == 429:
        return "ERROR AbuseIPDB: límite de peticiones alcanzado; reintenta más tarde."
    if respuesta.status_code >= 400:
        return f"ERROR AbuseIPDB: HTTP {respuesta.status_code}."

    try:
        payload = respuesta.json()
    except ValueError:
        return "ERROR AbuseIPDB: la respuesta no es JSON válido."

    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return "ERROR AbuseIPDB: la respuesta no contiene el campo 'data'."

    _CACHE.set(cache_key, data)
    return _formatear(ip, data, from_cache=False)
