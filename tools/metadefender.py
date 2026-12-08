"""Análisis multi-motor con MetaDefender Cloud (OPSWAT).

Soporta hashes (consulta directa), URLs (envío + sondeo asíncrono) e IPs y
dominios (reputación). La clasificación es determinista y se basa en el
veredicto agregado y en el número de motores que detectan la amenaza.
"""

from __future__ import annotations

import time
from typing import Literal

import requests
from langchain_core.tools import tool

from config import config

from .cache import TTLCache
from .ioc import (
    detectar_tipo,
    es_dominio,
    es_hash,
    es_ip,
    es_url,
    limpiar_borde,
    normalizar_ioc,
)

_BASE_URL = "https://api.metadefender.com/v4"
_CACHE = TTLCache(ttl_seconds=3600, max_entries=256)
_TIMEOUT = 15
_URL_MAX_INTENTOS = 6
_URL_ESPERA_SEGUNDOS = 2


def _entero(valor: object) -> int:
    try:
        return int(valor)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _headers(json_body: bool = False) -> dict[str, str]:
    headers = {
        "apikey": config.METADEFENDER_API_KEY or "",
        "Accept": "application/json",
    }
    if json_body:
        headers["Content-Type"] = "application/json"
    return headers


def _peticion(
    metodo: str,
    url: str,
    *,
    json_body: bool = False,
    payload: dict | None = None,
) -> tuple[dict | None, str | None]:
    """Realiza una petición y normaliza los errores para no romper la tool."""
    try:
        respuesta = requests.request(
            metodo,
            url,
            headers=_headers(json_body=json_body),
            timeout=_TIMEOUT,
            json=payload,
        )
    except requests.RequestException as exc:
        return None, f"no se pudo conectar ({exc})"

    if respuesta.status_code == 404:
        return None, "not_found"
    if respuesta.status_code in (401, 403):
        return None, "clave de API no válida o sin permisos"
    if respuesta.status_code == 429:
        return None, "límite de peticiones alcanzado"
    if respuesta.status_code >= 400:
        return None, f"HTTP {respuesta.status_code}"

    try:
        payload = respuesta.json()
    except ValueError:
        return None, "la respuesta no es JSON válido"

    if not isinstance(payload, dict):
        return None, "la respuesta JSON no es un objeto"
    return payload, None


def _progreso(data: dict) -> int:
    process_info = data.get("process_info")
    if not isinstance(process_info, dict):
        return 0
    return _entero(process_info.get("progress_percentage"))


def _consultar_hash(hash_value: str) -> tuple[dict | None, str | None]:
    return _peticion("GET", f"{_BASE_URL}/hash/{hash_value}")


def _consultar_ip(ip: str) -> tuple[dict | None, str | None]:
    return _peticion("GET", f"{_BASE_URL}/ip/{ip}")


def _consultar_domain(domain: str) -> tuple[dict | None, str | None]:
    return _peticion("GET", f"{_BASE_URL}/domain/{domain}")


def _consultar_url(url: str) -> tuple[dict | None, str | None]:
    data, error = _peticion(
        "POST",
        f"{_BASE_URL}/url",
        json_body=True,
        payload={"url": url},
    )
    if error:
        return None, error
    if data is None:
        return None, "respuesta vacía al enviar la URL"

    data_id = data.get("data_id") or data.get("id") or data.get("scan_id")
    if not data_id:
        # Algunos planes pueden devolver el resultado directamente.
        return data, None

    for _ in range(_URL_MAX_INTENTOS):
        if _progreso(data) >= 100 or data.get("scan_results"):
            break
        time.sleep(_URL_ESPERA_SEGUNDOS)
        data, error = _peticion("GET", f"{_BASE_URL}/url/{data_id}")
        if error == "not_found":
            return None, f"análisis no encontrado (data_id={data_id})"
        if error:
            return None, error
        if data is None:
            return None, "respuesta vacía al consultar el análisis de URL"

    data["_data_id"] = data_id
    return data, None


def _texto(valor: object) -> str:
    if isinstance(valor, dict):
        return ", ".join(str(v) for v in valor.values() if v)
    return str(valor) if valor else ""


def _pais(data: dict, lookup: dict) -> str:
    for contenedor in (lookup, data):
        for clave in ("country", "country_name", "country_code"):
            valor = contenedor.get(clave)
            if isinstance(valor, dict):
                valor = valor.get("name") or valor.get("code")
            if valor:
                return str(valor)

    geo_info = data.get("geo_info")
    if isinstance(geo_info, dict):
        pais = geo_info.get("country")
        if isinstance(pais, dict):
            pais = pais.get("name") or pais.get("code")
        if pais:
            return str(pais)

    return "desconocido"


def _clasificar_scan(scan: dict) -> tuple[str, str, int, int, list[str]]:
    """Clasificación determinista de un análisis de hash/URL."""
    veredicto = str(scan.get("scan_all_result_a") or "").strip()
    texto = veredicto.lower()

    detalles = scan.get("scan_details")
    if not isinstance(detalles, dict):
        detalles = {}

    total = _entero(scan.get("total_avs"))
    detectados = _entero(scan.get("total_detected_avs"))

    motores: list[str] = []
    detectados_calculados = 0
    for motor, info in detalles.items():
        if not isinstance(info, dict):
            continue
        amenaza = info.get("threat_found") or ""
        resultado_i = _entero(info.get("scan_result_i"))
        if amenaza or resultado_i > 0:
            detectados_calculados += 1
            motores.append(f"{motor}: {amenaza or 'deteccion'}")

    if total == 0 and detalles:
        total = len(detalles)
    if detectados == 0 and detectados_calculados:
        detectados = detectados_calculados

    if "infected" in texto or detectados > 5:
        clasificacion = "MALICIOSO"
    elif detectados > 0 or "suspicious" in texto:
        clasificacion = "SOSPECHOSO"
    elif "clean" in texto or (total > 0 and detectados == 0):
        clasificacion = "LIMPIO"
    else:
        clasificacion = "SIN DATOS"

    return clasificacion, veredicto, total, detectados, motores[:8]


def _clasificar_reputacion(
    data: dict, lookup: dict, detected_by: int, datos_reconocidos: bool
) -> str:
    texto = f"{_texto(data.get('reputation'))} {_texto(lookup.get('reputation'))}".lower()

    if any(clave in texto for clave in ("malicious", "malware", "phishing", "infected")):
        return "MALICIOSO"
    if "suspicious" in texto:
        return "SOSPECHOSO"
    if "unknown" in texto or "unrated" in texto:
        return "SIN DATOS"
    if detected_by >= 3:
        return "MALICIOSO"
    if detected_by > 0:
        return "SOSPECHOSO"
    if "clean" in texto:
        return "LIMPIO"
    if datos_reconocidos:
        return "LIMPIO"
    return "SIN DATOS"


def _formatear_scan(indicator: str, tipo: str, data: dict, from_cache: bool) -> str:
    if data.get("_sin_datos"):
        return (
            "ANALISIS METADEFENDER\n"
            f"Indicador: {indicator}\n"
            f"Tipo: {tipo}\n"
            "Resultado: sin datos previos en MetaDefender.\n"
            f"Fuente: {'cache local' if from_cache else 'MetaDefender API'}"
        )

    scan = data.get("scan_results")
    if not isinstance(scan, dict):
        scan = {}

    if not scan:
        progreso = _progreso(data)
        data_id = data.get("_data_id") or data.get("data_id") or "desconocido"
        return (
            "ANALISIS METADEFENDER\n"
            f"Indicador: {indicator}\n"
            f"Tipo: {tipo}\n"
            f"Estado: análisis en curso o sin resultados (progreso: {progreso}%)\n"
            f"Data ID: {data_id}\n"
            "Clasificacion: PENDIENTE\n"
            f"Fuente: {'cache local' if from_cache else 'MetaDefender API'}"
        )

    clasificacion, veredicto, total, detectados, motores = _clasificar_scan(scan)

    lineas = [
        "ANALISIS METADEFENDER",
        f"Indicador: {indicator}",
        f"Tipo: {tipo}",
    ]
    if veredicto:
        lineas.append(f"Veredicto agregado: {veredicto}")
    lineas.extend(
        [
            f"Detecciones: {detectados}/{total}",
            f"Clasificacion: {clasificacion}",
        ]
    )

    file_info = data.get("file_info")
    if isinstance(file_info, dict):
        tipo_fichero = file_info.get("file_type")
        tamano = file_info.get("file_size")
        if tipo_fichero:
            lineas.append(f"Tipo de fichero: {tipo_fichero}")
        if tamano:
            lineas.append(f"Tamaño: {tamano} bytes")

    if motores:
        lineas.append("Motores que detectan:")
        lineas.extend(f"- {motor}" for motor in motores)

    lineas.append(
        f"Fuente: {'cache local' if from_cache else 'MetaDefender API'}"
    )
    return "\n".join(lineas)


def _formatear_reputacion(
    indicator: str, tipo: str, data: dict, from_cache: bool
) -> str:
    if data.get("_sin_datos"):
        return (
            "ANALISIS METADEFENDER\n"
            f"Indicador: {indicator}\n"
            f"Tipo: {tipo}\n"
            "Resultado: sin datos previos en MetaDefender.\n"
            f"Fuente: {'cache local' if from_cache else 'MetaDefender API'}"
        )

    lookup = data.get("lookup_results")
    if not isinstance(lookup, dict):
        lookup = {}

    detected_by = _entero(lookup.get("detected_by"))
    reputacion = (
        _texto(data.get("reputation")) or _texto(lookup.get("reputation")) or "desconocida"
    )

    sources = lookup.get("sources")
    if isinstance(sources, dict):
        sources = list(sources.values())

    nombres: list[str] = []
    fuentes_con_deteccion = 0
    if isinstance(sources, list):
        for source in sources[:10]:
            if not isinstance(source, dict):
                continue
            nombre = (
                source.get("source")
                or source.get("name")
                or source.get("provider")
            )
            deteccion = (
                source.get("detection")
                or source.get("result")
                or source.get("threat")
            )
            if nombre:
                nombres.append(f"{nombre}: {deteccion or 'sin detalle'}")
            if deteccion:
                fuentes_con_deteccion += 1

    if detected_by == 0 and fuentes_con_deteccion:
        detected_by = fuentes_con_deteccion

    datos_reconocidos = (
        "detected_by" in lookup
        or "sources" in lookup
        or "reputation" in lookup
        or bool(data.get("reputation"))
    )
    clasificacion = _clasificar_reputacion(
        data, lookup, detected_by, datos_reconocidos
    )

    lineas = [
        "ANALISIS METADEFENDER",
        f"Indicador: {indicator}",
        f"Tipo: {tipo}",
        f"Fuentes que detectan: {detected_by}",
        f"Reputacion: {reputacion}",
        f"Pais: {_pais(data, lookup)}",
        f"Clasificacion: {clasificacion}",
    ]
    if nombres:
        lineas.append("Fuentes:")
        lineas.extend(f"- {nombre}" for nombre in nombres)
    lineas.append(
        f"Fuente: {'cache local' if from_cache else 'MetaDefender API'}"
    )
    return "\n".join(lineas)


def _formatear_indicador(
    indicator: str, tipo: str, data: dict, from_cache: bool
) -> str:
    if tipo in {"ip", "domain"}:
        return _formatear_reputacion(indicator, tipo, data, from_cache)
    return _formatear_scan(indicator, tipo, data, from_cache)


@tool
def consultar_metadefender(
    indicador: str,
    tipo: Literal["ip", "domain", "url", "hash"] | None = None,
) -> str:
    """Analiza un IOC con MetaDefender Cloud (OPSWAT).

    - Hash (MD5/SHA1/SHA256): consulta el análisis multi-motor existente.
    - URL: la envía a analizar y sondea el resultado durante unos segundos.
    - IP y dominio: consulta su reputación.

    La clasificación es determinista:
      - MALICIOSO: veredicto "infected" o más de 5 motores detectan.
      - SOSPECHOSO: entre 1 y 5 detecciones, o veredicto "suspicious".
      - LIMPIO: sin detecciones y veredicto "clean".
      - PENDIENTE/SIN DATOS: el análisis no ha terminado o no existe.

    Args:
        indicador: IP, dominio, URL o hash a consultar.
        tipo: Tipo de IOC. Si se omite, se detecta automáticamente.

    Returns:
        Informe de MetaDefender o un mensaje que empieza por "ERROR:".
    """
    indicador = limpiar_borde(indicador or "")
    if not indicador:
        return "ERROR: el indicador no puede estar vacío."

    if not config.METADEFENDER_API_KEY:
        return "ERROR: METADEFENDER_API_KEY no configurada."

    tipo_detectado = tipo.strip().lower() if tipo else detectar_tipo(indicador)
    if tipo_detectado not in {"ip", "domain", "url", "hash"}:
        return "ERROR: no se pudo detectar el tipo de IOC (ip, domain, url o hash)."

    if tipo_detectado == "hash" and not es_hash(indicador):
        return (
            "ERROR: hash inválido. Debe tener 32 (MD5), 40 (SHA1) "
            "o 64 (SHA256) caracteres hexadecimales."
        )
    if tipo_detectado == "ip" and not es_ip(indicador):
        return "ERROR: dirección IP no válida."
    if tipo_detectado == "url" and not es_url(indicador):
        return "ERROR: URL no válida."
    if tipo_detectado == "domain" and not es_dominio(indicador):
        return "ERROR: dominio no válido."

    indicador = normalizar_ioc(indicador, tipo_detectado)
    cache_key = ("metadefender", tipo_detectado, indicador.lower())

    cached = _CACHE.get(cache_key)
    if cached is not None:
        return _formatear_indicador(
            indicador, tipo_detectado, cached, from_cache=True
        )

    try:
        if tipo_detectado == "hash":
            data, error = _consultar_hash(indicador)
        elif tipo_detectado == "url":
            data, error = _consultar_url(indicador)
        elif tipo_detectado == "domain":
            data, error = _consultar_domain(indicador)
        else:
            data, error = _consultar_ip(indicador)

        if error == "not_found":
            data = {"_sin_datos": True}
            _CACHE.set(cache_key, data)
            return _formatear_indicador(
                indicador, tipo_detectado, data, from_cache=False
            )
        if error:
            return f"ERROR MetaDefender: {error}."
        if data is None:
            return "ERROR MetaDefender: respuesta vacía."

        # No cacheamos análisis de URL todavía en curso.
        if tipo_detectado != "url" or data.get("scan_results"):
            _CACHE.set(cache_key, data)

        return _formatear_indicador(
            indicador, tipo_detectado, data, from_cache=False
        )

    except Exception as exc:  # noqa: BLE001 - una tool nunca debe romper al agente
        return f"ERROR MetaDefender: {exc}"
