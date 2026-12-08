"""Heurísticas estructurales para evaluar la reputación de URLs y dominios.

No es threat intelligence real: son señales deterministas que complementan a
VirusTotal y MetaDefender. El resultado nunca debe tratarse como veredicto
definitivo por sí solo.
"""

from __future__ import annotations

import re
from urllib.parse import SplitResult, urlsplit

from langchain_core.tools import tool

from .ioc import desofuscar, es_dominio, es_ip, limpiar_borde

_TLDS_SOSPECHOSOS = {
    "bar", "best", "bid", "buzz", "cam", "cf", "cfd", "click", "cyou",
    "date", "download", "fit", "fun", "gdn", "gq", "host", "icu", "link",
    "live", "loan", "lol", "ml", "monster", "mov", "online", "party",
    "press", "quest", "racing", "rest", "review", "sbs", "science", "shop",
    "site", "space", "store", "stream", "surf", "tk", "top", "trade",
    "vip", "webcam", "website", "win", "work", "xyz", "zip",
}

_ACORTADORES = {
    "0rz.tw", "anon.to", "bit.ly", "buff.ly", "clck.ru", "cutt.ly",
    "goo.gl", "is.gd", "lnkd.in", "ow.ly", "qr.ae", "rb.gy", "rebrand.ly",
    "s.id", "shorturl.at", "t.co", "t.ly", "tiny.cc", "tinyurl.com",
    "urlz.fr", "v.gd",
}

_PALABRAS_SOSPECHOSAS = re.compile(
    r"(login|sign[-_]?in|verify|verificaci[oó]n|secure|seguridad|account|"
    r"cuenta|update|actualiza|password|contrase[nñ]a|credential|banking|"
    r"banco|paypal|wallet|crypto|bitcoin|invoice|factura|payment|pago|"
    r"refund|support|soporte|unlock|recovery|recupera|confirm|gift|prize|"
    r"bonus|free|promo|claim|alert|suspend|limited|validation|auth)",
    re.IGNORECASE,
)

_PUERTOS_NORMALES = {None, 80, 443, 8080, 8443}


def _extraer_partes(entrada: str) -> tuple[SplitResult | None, str | None, str]:
    """Separa URL/host de la entrada, admitiendo dominios sin esquema."""
    valor = limpiar_borde(desofuscar(entrada))
    if not valor:
        return None, None, valor

    # Una IP suelta no se evalúa aquí: para eso están AbuseIPDB/VirusTotal.
    if es_ip(valor):
        return None, None, valor

    if "://" not in valor:
        valor = "http://" + valor

    try:
        partes = urlsplit(valor)
    except ValueError:
        return None, None, valor

    host = (partes.hostname or "").lower().rstrip(".")
    return partes, host, valor


def _nivel_riesgo(puntuacion: int) -> str:
    if puntuacion >= 70:
        return "ALTO"
    if puntuacion >= 30:
        return "MEDIO"
    return "BAJO"


@tool
def evaluar_reputacion_web(url_o_dominio: str) -> str:
    """Evalúa heurísticamente la reputación estructural de una URL o dominio.

    Analiza el TLD, uso de punycode, longitud del host, guiones, dígitos,
    subdominios, acortadores, credenciales embebidas, puertos no habituales,
    palabras típicas de phishing y longitud de la URL.

    Es una señal complementaria: contrasta siempre con VirusTotal y
    MetaDefender antes de concluir que un IOC es malicioso.

    Args:
        url_o_dominio: URL completa o dominio sin esquema.

    Returns:
        Puntuación de riesgo 0-100, nivel y factores detectados.
    """
    partes, host, valor = _extraer_partes(url_o_dominio)

    if host is None:
        if es_ip(valor):
            return (
                "REPUTACION WEB\n"
                f"Entrada: {valor}\n"
                "Aviso: es una IP; usa consultar_abuseipdb o "
                "virustotal_checker para reputación de IP."
            )
        return "ERROR: no se pudo extraer un dominio o URL válidos."

    es_host_ip = es_ip(host)
    if not es_host_ip and not es_dominio(host):
        return f"ERROR: host no válido: {host}"

    factores: list[tuple[int, str]] = []
    etiquetas = host.split(".")
    tld = etiquetas[-1]

    if tld in _TLDS_SOSPECHOSOS:
        factores.append((20, f"TLD frecuentemente abusado: .{tld}"))
    if "xn--" in host:
        factores.append((25, "Dominio internacionalizado/punycode (posible homógrafo)"))
    if len(host) > 30:
        factores.append((10, f"Host muy largo ({len(host)} caracteres)"))
    if host.count("-") >= 3:
        factores.append((10, "Exceso de guiones en el dominio"))
    if len(etiquetas) >= 2 and sum(caracter.isdigit() for caracter in etiquetas[-2]) >= 4:
        factores.append((10, "Exceso de dígitos en el dominio"))
    if len(etiquetas) - 2 >= 3:
        factores.append((10, f"Demasiados subdominios ({len(etiquetas) - 2})"))
    if host in _ACORTADORES:
        factores.append((20, "Acortador de URLs"))
    if es_host_ip:
        factores.append((30, "La URL usa una IP literal en lugar de un dominio"))
    if partes is not None and (partes.username or "@" in partes.netloc):
        factores.append((20, "Credenciales embebidas o '@' en la URL"))

    puerto_valido = True
    try:
        puerto = partes.port if partes is not None else None
    except ValueError:
        puerto = None
        puerto_valido = False
        factores.append((10, "Puerto no válido"))

    if puerto_valido and puerto not in _PUERTOS_NORMALES:
        factores.append((10, f"Puerto no habitual: {puerto}"))

    ruta = partes.path if partes is not None else ""
    if _PALABRAS_SOSPECHOSAS.search(host + ruta):
        factores.append((15, "Palabras clave típicas de phishing en host o ruta"))

    longitud_total = len(partes.geturl()) if partes is not None else len(valor)
    if longitud_total > 200:
        factores.append((10, "URL excesivamente larga"))

    puntuacion = min(100, sum(puntos for puntos, _ in factores))
    nivel = _nivel_riesgo(puntuacion)

    lineas = [
        "REPUTACION WEB (HEURISTICA)",
        f"Entrada: {valor}",
        f"Host: {host}",
        f"Puntuacion de riesgo: {puntuacion}/100",
        f"Nivel: {nivel}",
    ]

    if factores:
        lineas.append("Factores:")
        lineas.extend(
            f"- {motivo} (+{puntos})" for puntos, motivo in factores
        )
    else:
        lineas.append("Factores: sin señales sospechosas detectadas.")

    lineas.append(
        "Nota: heurística estructural; contrastar con VirusTotal y MetaDefender."
    )
    return "\n".join(lineas)
