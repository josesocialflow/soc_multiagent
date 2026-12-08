"""Enriquecimiento determinista de un único IOC combinando varias fuentes.

Este módulo no orquesta alertas completas: eso lo hace el agente. Aquí solo se
resuelve una pregunta concreta y auditable: "¿qué dicen las fuentes sobre este
IOC y cuál es el veredicto combinado?".
"""

from __future__ import annotations

import re
from typing import Literal

from langchain_core.tools import BaseTool, tool

from .abuseipdb import consultar_abuseipdb
from .ioc import (
    detectar_tipo,
    es_dominio,
    es_hash,
    es_ip,
    es_url,
    limpiar_borde,
    normalizar_ioc,
)
from .metadefender import consultar_metadefender
from .reputacion import evaluar_reputacion_web
from .virustotal import virustotal_checker

_CLASIFICACION_RE = re.compile(r"^Clasificacion:\s*(.+)$", re.MULTILINE)
_NIVEL_RE = re.compile(r"^Nivel:\s*(.+)$", re.MULTILINE)

# Fuentes de threat intelligence que se esperan para cada tipo de IOC.
# La reputación heurística se muestra aparte y no cuenta para el veredicto.
_FUENTES_ESPERADAS = {
    "ip": ("VirusTotal", "AbuseIPDB", "MetaDefender"),
    "hash": ("VirusTotal", "MetaDefender"),
    "url": ("VirusTotal", "MetaDefender"),
    "domain": ("VirusTotal", "MetaDefender"),
}


def _extraer_clasificacion(texto: str) -> str:
    """Extrae la clasificación de la salida de una tool de threat intelligence."""
    if texto.lstrip().startswith("ERROR"):
        return "ERROR"

    coincidencia = _CLASIFICACION_RE.search(texto)
    if coincidencia is None:
        return "SIN DATOS"

    valor = coincidencia.group(1).strip().upper()
    if valor.startswith("MALICIOSO"):
        return "MALICIOSO"
    if valor.startswith("SOSPECHOSO"):
        return "SOSPECHOSO"
    if valor.startswith("LIMPIO"):
        return "LIMPIO"
    if valor.startswith("PENDIENTE"):
        return "SIN DATOS"
    return "SIN DATOS"


def _extraer_nivel_reputacion(texto: str) -> str:
    """Extrae el nivel ALTO/MEDIO/BAJO de la heurística web."""
    if texto.lstrip().startswith("ERROR"):
        return "ERROR"

    coincidencia = _NIVEL_RE.search(texto)
    if coincidencia is None:
        return "SIN DATOS"

    valor = coincidencia.group(1).strip().upper()
    if valor.startswith("ALTO"):
        return "ALTO"
    if valor.startswith("MEDIO"):
        return "MEDIO"
    if valor.startswith("BAJO"):
        return "BAJO"
    return "SIN DATOS"


def _ejecutar(nombre: str, herramienta: BaseTool, argumentos: dict) -> dict[str, str]:
    """Ejecuta una tool y normaliza su resultado para el router."""
    try:
        texto = str(herramienta.invoke(argumentos))
    except Exception as exc:  # noqa: BLE001 - el router nunca debe romper al agente
        texto = f"ERROR {nombre}: {exc}"

    return {
        "nombre": nombre,
        "texto": texto,
        "clasificacion": _extraer_clasificacion(texto),
    }


def _combinar(resultados: list[dict[str, str]], tipo: str) -> tuple[str, str]:
    """Aplica las reglas de decisión deterministas entre fuentes."""
    clasificaciones = [resultado["clasificacion"] for resultado in resultados]

    if "MALICIOSO" in clasificaciones:
        return (
            "MALICIOSO",
            "Al menos una fuente de threat intelligence lo clasifica como malicioso.",
        )
    if "SOSPECHOSO" in clasificaciones:
        return (
            "SOSPECHOSO",
            "Al menos una fuente de threat intelligence lo clasifica como sospechoso.",
        )

    con_datos = [
        resultado
        for resultado in resultados
        if resultado["clasificacion"] in {"LIMPIO", "SOSPECHOSO", "MALICIOSO"}
    ]
    esperadas = len(_FUENTES_ESPERADAS[tipo])

    if len(con_datos) == esperadas and all(
        resultado["clasificacion"] == "LIMPIO" for resultado in con_datos
    ):
        return (
            "LIMPIO",
            "Todas las fuentes consultadas lo clasifican como limpio.",
        )

    if con_datos:
        return (
            "PARCIAL",
            "Algunas fuentes no devolvieron datos; no se puede concluir que sea limpio.",
        )

    return "SIN DATOS", "Ninguna fuente devolvió datos."


@tool
def enriquecer_ioc(
    indicador: str,
    tipo: Literal["ip", "domain", "url", "hash"] | None = None,
) -> str:
    """Enriquece un único IOC consultando las fuentes adecuadas según su tipo.

    Routing determinista:
      - IP: VirusTotal + AbuseIPDB + MetaDefender.
      - Hash: VirusTotal + MetaDefender.
      - URL: VirusTotal + MetaDefender + reputación web heurística.
      - Dominio: VirusTotal + MetaDefender + reputación web heurística.

    Veredicto combinado, sin intervención del LLM:
      - MALICIOSO: al menos una fuente de threat intelligence lo clasifica así.
      - SOSPECHOSO: ninguna maliciosa, pero alguna sospechosa.
      - LIMPIO: todas las fuentes esperadas tienen datos y dicen LIMPIO.
      - PARCIAL: hay datos, pero falta alguna fuente; no se asume limpio.
      - SIN DATOS: ninguna fuente devolvió datos.

    La reputación heurística se incluye como señal complementaria y no altera
    el veredicto por sí sola.

    Args:
        indicador: IP, dominio, URL o hash (MD5/SHA1/SHA256) a enriquecer.
        tipo: Tipo de IOC. Si se omite, se detecta automáticamente.

    Returns:
        Informe con resumen por fuente, veredicto combinado y evidencia completa
        de cada fuente, o un mensaje que empieza por "ERROR:".
    """
    indicador = limpiar_borde(indicador or "")
    if not indicador:
        return "ERROR: el indicador no puede estar vacío."

    tipo_detectado = (
        tipo.strip().lower() if tipo else detectar_tipo(indicador)
    ) or ""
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

    resultados: list[dict[str, str]] = [
        _ejecutar(
            "VirusTotal",
            virustotal_checker,
            {"indicator": indicador, "indicator_type": tipo_detectado},
        )
    ]

    if tipo_detectado == "ip":
        resultados.append(
            _ejecutar("AbuseIPDB", consultar_abuseipdb, {"ip": indicador})
        )

    resultados.append(
        _ejecutar(
            "MetaDefender",
            consultar_metadefender,
            {"indicador": indicador, "tipo": tipo_detectado},
        )
    )

    reputacion_texto: str | None = None
    nivel_reputacion: str | None = None
    if tipo_detectado in {"url", "domain"}:
        resultado_reputacion = _ejecutar(
            "Reputacion web",
            evaluar_reputacion_web,
            {"url_o_dominio": indicador},
        )
        reputacion_texto = resultado_reputacion["texto"]
        nivel_reputacion = _extraer_nivel_reputacion(reputacion_texto)

    veredicto, motivo = _combinar(resultados, tipo_detectado)
    con_datos = sum(
        1
        for resultado in resultados
        if resultado["clasificacion"] in {"LIMPIO", "SOSPECHOSO", "MALICIOSO"}
    )
    esperadas = len(_FUENTES_ESPERADAS[tipo_detectado])

    lineas = [
        "ENRIQUECIMIENTO IOC",
        f"Indicador: {indicador}",
        f"Tipo: {tipo_detectado}",
        f"Fuentes esperadas: {esperadas}",
        f"Fuentes con datos: {con_datos}",
        "",
        f"VEREDICTO COMBINADO: {veredicto}",
        f"Motivo: {motivo}",
        "",
        "Resumen por fuente:",
    ]
    lineas.extend(
        f"- {resultado['nombre']}: {resultado['clasificacion']}"
        for resultado in resultados
    )
    if nivel_reputacion is not None:
        lineas.append(f"- Heuristica web: {nivel_reputacion} (informativa)")

    lineas.extend(["", "EVIDENCIA POR FUENTE"])
    for resultado in resultados:
        lineas.append(f"--- {resultado['nombre']} ---")
        lineas.append(resultado["texto"].strip())
        lineas.append("")

    if reputacion_texto is not None:
        lineas.append("--- Reputacion web (informativa) ---")
        lineas.append(reputacion_texto.strip())
        lineas.append("")

    lineas.append(
        "Nota: el veredicto combina solo fuentes de threat intelligence; "
        "la heuristica web es complementaria y no altera el veredicto."
    )
    return "\n".join(lineas)
