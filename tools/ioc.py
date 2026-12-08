"""Detección, validación y normalización de Indicadores de Compromiso (IOCs).

Todas las funciones de este módulo son deterministas y no hacen peticiones de
red. Se usan como router para decidir qué API de threat intelligence consultar.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from langchain_core.tools import tool

TipoIOC = Literal["ip", "domain", "url", "hash"]

_HASH_LENGTHS = {32, 40, 64}  # MD5, SHA1 y SHA256

# Extensiones que suelen aparecer en alertas y que no deben confundirse con
# dominios (por ejemplo, "malware.exe"). No incluimos .zip ni .mov porque son
# TLD reales y podrían ser dominios legítimos o maliciosos.
_EXTENSIONES_ARCHIVO = {
    "apk", "asp", "aspx", "bak", "bat", "bin", "c", "cfg", "class", "cmd",
    "config", "cpp", "csv", "dat", "db", "deb", "dll", "dmg", "doc", "docx",
    "exe", "go", "h", "hpp", "htm", "html", "img", "ini", "iso", "jar",
    "java", "jsp", "js", "jse", "lnk", "log", "msi", "odp", "ods", "odt",
    "old", "pdf", "php", "pkg", "ppt", "pptx", "ps1", "pyc", "rb", "rpm",
    "rtf", "scr", "sql", "sys", "tmp", "toml", "txt", "vbe", "vbs", "xls",
    "xlsx", "xml", "yaml", "yml",
}

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:.])")
_HASH_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,64}(?![0-9A-Fa-f])")
_DOMAIN_RE = re.compile(
    r"(?<![\w@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})(?![\w-])"
)


def desofuscar(texto: str) -> str:
    """Convierte IOCs ofuscados (hxxp, [.], (.), etc.) a su forma real."""
    resultado = texto
    reemplazos = (
        (r"hxxps", "https"),
        (r"hxxp", "http"),
        (r"\[\.\]", "."),
        (r"\(\.\)", "."),
        (r"\[:\]", ":"),
        (r"\[@\]", "@"),
        (r"\[/\]", "/"),
        (r"\\\.", "."),
    )
    for patron, valor in reemplazos:
        resultado = re.sub(patron, valor, resultado, flags=re.IGNORECASE)
    return resultado


def limpiar_borde(valor: str) -> str:
    """Elimina espacios y puntuación que suele acompañar al IOC en un texto."""
    return valor.strip().strip(".,;:!?'\")]}")


def es_ip(valor: str) -> bool:
    """Comprueba si un texto es una IP válida (IPv4 o IPv6)."""
    try:
        ipaddress.ip_address(valor.strip())
        return True
    except ValueError:
        return False


def es_hash(valor: str) -> bool:
    """Comprueba si un texto es un hash MD5, SHA1 o SHA256 hexadecimal."""
    valor = valor.strip()
    return (
        len(valor) in _HASH_LENGTHS
        and re.fullmatch(r"[0-9A-Fa-f]+", valor) is not None
    )


def es_dominio(valor: str) -> bool:
    """Valida un nombre de dominio de forma conservadora."""
    valor = valor.strip().rstrip(".").lower()
    if not valor or len(valor) > 253 or valor.startswith(".") or ".." in valor:
        return False

    etiquetas = valor.split(".")
    if len(etiquetas) < 2:
        return False
    if any(not etiqueta or len(etiqueta) > 63 for etiqueta in etiquetas):
        return False
    if etiquetas[-1] in _EXTENSIONES_ARCHIVO:
        return False

    for etiqueta in etiquetas:
        if not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", etiqueta
        ):
            return False

    tld = etiquetas[-1]
    return bool(
        re.fullmatch(r"[A-Za-z]{2,63}", tld) or tld.startswith("xn--")
    )


def es_url(valor: str) -> bool:
    """Comprueba si un texto es una URL con esquema y host válidos."""
    try:
        partes = urlsplit(valor.strip())
        return partes.scheme.lower() in {"http", "https", "ftp"} and bool(
            partes.hostname
        )
    except ValueError:
        return False


def normalizar_url(valor: str) -> str:
    """Normaliza esquema y host para poder deduplicar URLs."""
    valor = limpiar_borde(valor)
    try:
        partes = urlsplit(valor)
        host = (partes.hostname or "").lower().rstrip(".")
        if not host:
            return valor

        netloc = host
        if partes.port is not None:
            netloc = f"{netloc}:{partes.port}"
        if partes.username:
            credenciales = partes.username
            if partes.password:
                credenciales += f":{partes.password}"
            netloc = f"{credenciales}@{netloc}"

        return urlunsplit(
            (partes.scheme.lower(), netloc, partes.path, partes.query, "")
        )
    except ValueError:
        return valor


def normalizar_ioc(valor: str, tipo: str) -> str:
    """Devuelve el IOC en una forma canónica según su tipo."""
    valor = limpiar_borde(valor)

    if tipo == "url":
        return normalizar_url(valor)
    if tipo == "domain":
        return valor.lower().rstrip(".")
    if tipo == "hash":
        return valor.lower()
    if tipo == "ip":
        try:
            return ipaddress.ip_address(valor).compressed
        except ValueError:
            return valor
    return valor


def detectar_tipo(valor: str) -> TipoIOC | None:
    """Detecta automáticamente si un texto es IP, dominio, URL o hash."""
    valor = limpiar_borde(desofuscar(valor))
    if not valor:
        return None

    if es_url(valor):
        return "url"
    if es_ip(valor):
        return "ip"
    if es_hash(valor):
        return "hash"
    if es_dominio(valor):
        return "domain"
    return None


@tool
def extraer_iocs(texto: str) -> str:
    """Extrae los IOCs presentes en una alerta o texto libre.

    Detecta y normaliza direcciones IP, dominios, URLs y hashes (MD5, SHA1 y
    SHA256). Entiende IOCs ofuscados habitualmente en alertas: ``hxxp://``,
    ``[.]``, ``(.)``, ``[:]``, etc.

    Args:
        texto: Texto de la alerta o del correo que se quiere analizar.

    Returns:
        Lista agrupada por tipo con los IOCs únicos encontrados.
    """
    if not texto or not texto.strip():
        return "No se detectaron IOCs: el texto está vacío."

    limpio = desofuscar(texto)
    ips: set[str] = set()
    dominios: set[str] = set()
    urls: set[str] = set()
    hashes: set[str] = set()

    # URLs (y host embebido, por si es una IP o un dominio).
    for coincidencia in _URL_RE.finditer(limpio):
        bruto = limpiar_borde(coincidencia.group(0))
        if not es_url(bruto):
            continue
        url = normalizar_url(bruto)
        urls.add(url)

        host = urlsplit(url).hostname or ""
        if es_ip(host):
            ips.add(normalizar_ioc(host, "ip"))
        elif es_dominio(host):
            dominios.add(normalizar_ioc(host, "domain"))

    # IPs y hashes.
    for coincidencia in _IPV4_RE.finditer(limpio):
        candidato = limpiar_borde(coincidencia.group(0))
        if es_ip(candidato):
            ips.add(normalizar_ioc(candidato, "ip"))

    for coincidencia in _IPV6_RE.finditer(limpio):
        candidato = limpiar_borde(coincidencia.group(0))
        if es_ip(candidato):
            ips.add(normalizar_ioc(candidato, "ip"))

    for coincidencia in _HASH_RE.finditer(limpio):
        candidato = limpiar_borde(coincidencia.group(0))
        if es_hash(candidato):
            hashes.add(candidato.lower())

    # Dominios del resto del texto.
    for coincidencia in _DOMAIN_RE.finditer(limpio):
        candidato = limpiar_borde(coincidencia.group(0)).rstrip(".")
        if es_dominio(candidato):
            dominios.add(normalizar_ioc(candidato, "domain"))

    total = len(ips) + len(dominios) + len(urls) + len(hashes)
    if total == 0:
        return "No se detectaron IOCs en el texto."

    lineas = ["IOCS DETECTADOS"]
    for etiqueta, valores in (
        ("IPs", ips),
        ("Dominios", dominios),
        ("URLs", urls),
        ("Hashes", hashes),
    ):
        contenido = ", ".join(sorted(valores)) if valores else "ninguno"
        lineas.append(f"{etiqueta} ({len(valores)}): {contenido}")
    lineas.append(f"Total: {total}")
    return "\n".join(lineas)


@tool
def validar_ioc(indicador: str, tipo: TipoIOC | None = None) -> str:
    """Valida un IOC y devuelve su tipo y forma normalizada.

    Args:
        indicador: IP, dominio, URL o hash que se quiere validar.
        tipo: Tipo esperado. Si se omite, se detecta automáticamente.

    Returns:
        Resultado de la validación con el tipo detectado y el valor normalizado.
    """
    valor = limpiar_borde(desofuscar(indicador or ""))
    if not valor:
        return "IOC INVÁLIDO: el indicador está vacío."

    detectado = detectar_tipo(valor)
    tipo_esperado = tipo.strip().lower() if tipo else None

    if tipo_esperado is not None and detectado != tipo_esperado:
        return (
            "IOC INVÁLIDO\n"
            f"Indicador: {valor}\n"
            f"Tipo esperado: {tipo_esperado}\n"
            f"Tipo detectado: {detectado or 'desconocido'}"
        )

    if detectado is None:
        return (
            "IOC INVÁLIDO\n"
            f"Indicador: {valor}\n"
            "Motivo: no coincide con IP, dominio, URL ni hash (MD5/SHA1/SHA256)."
        )

    return (
        "IOC VÁLIDO\n"
        f"Indicador: {valor}\n"
        f"Tipo: {detectado}\n"
        f"Normalizado: {normalizar_ioc(valor, detectado)}"
    )
