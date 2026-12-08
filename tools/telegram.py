"""Notificaciones del SOC mediante un bot de Telegram."""

from __future__ import annotations

import html
import re
from typing import Literal

import requests
from langchain_core.tools import tool

from config import config
from fechas import fecha_alerta_desde_incident_id, formatear_fecha_alerta
from normalizacion import normalizar_riesgo

from .asuntos import normalizar_severidad

_API_BASE = "https://api.telegram.org/bot"
_MAX_LENGTH = 3800  # margen sobre el límite real de 4096
_TIMEOUT = 10

_ETIQUETAS_HTML = (
    r"(?:html|body|div|p|br|h[1-6]|table|thead|tbody|tr|td|th|"
    r"ul|ol|li|strong|em|b|i|u|s|code|pre|blockquote|span|a|tg-spoiler)"
)


def _url_envio(token: str) -> str:
    return f"{_API_BASE}{token}/sendMessage"


def _descripcion_error(respuesta: requests.Response) -> str:
    try:
        payload = respuesta.json()
    except ValueError:
        return ""
    if isinstance(payload, dict):
        descripcion = payload.get("description")
        if isinstance(descripcion, str) and descripcion:
            return descripcion
    return ""


def _retry_after(respuesta: requests.Response) -> int | None:
    try:
        payload = respuesta.json()
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None

    parametros = payload.get("parameters")
    if not isinstance(parametros, dict):
        return None

    try:
        return int(parametros.get("retry_after"))
    except (TypeError, ValueError):
        return None


def _a_texto_plano(texto: str) -> str:
    """Convierte HTML básico a texto plano para el fallback de Telegram."""
    texto = re.sub(r"<\s*li[^>]*>", "\n• ", texto, flags=re.IGNORECASE)
    texto = re.sub(r"<\s*br\s*/?>", "\n", texto, flags=re.IGNORECASE)
    texto = re.sub(
        r"</\s*(p|div|h[1-6]|tr|ul|ol|blockquote)\s*>",
        "\n",
        texto,
        flags=re.IGNORECASE,
    )
    texto = re.sub(
        rf"</?\s*{_ETIQUETAS_HTML}\b[^>]*>",
        "",
        texto,
        flags=re.IGNORECASE,
    )
    texto = html.unescape(texto)
    texto = re.sub(r"\n{3,}", "\n\n", texto)
    return texto.strip()


def _quitar_metadatos_duplicados(cuerpo: str) -> str:
    """Elimina líneas de ID y fecha para que solo quede la versión canónica."""
    resultado: list[str] = []

    for linea in cuerpo.strip().splitlines():
        limpia = linea.strip().lower()
        if limpia.startswith(
            (
                "id:",
                "🆔 id:",
                "id del incidente:",
                "🆔 id del incidente:",
                "📅 fecha",
                "fecha de la alerta:",
                "📅 fecha de la alerta:",
            )
        ):
            continue
        resultado.append(linea)

    texto = "\n".join(resultado).strip()
    return re.sub(r"\n{3,}", "\n\n", texto)


def _lineas_sin_vinetas(texto: str) -> list[str]:
    lineas: list[str] = []
    for linea in (texto or "").splitlines():
        limpia = linea.strip().lstrip("•-* ").strip()
        if limpia:
            lineas.append(limpia)
    return lineas


def _iocs_filtrados(texto: str) -> list[str]:
    """Excluye los IOCs LIMPIO del mensaje de Telegram."""
    return [
        linea
        for linea in _lineas_sin_vinetas(texto)
        if "LIMPIO" not in linea.upper()
    ]



def _respuesta(severidad: str) -> str:
    return {
        "CRITICA": "inmediata",
        "ALTA": "2h",
        "MEDIA": "24h",
        "BAJA": "revisión",
    }.get(normalizar_severidad(severidad) or "", "no determinada")


def _construir_mensaje_estructurado(
    titulo: str,
    iocs: str,
    acciones: str,
    riesgo: str,
    severidad: str,
    incidente: str,
    fecha_alerta: str,
) -> str:
    titulo_limpio = (
        (titulo or "").strip().lstrip("🚨").strip() or "Alerta de seguridad"
    )
    lineas = [f"🚨 {titulo_limpio}", ""]

    iocs_limpios = _iocs_filtrados(iocs)
    if iocs_limpios:
        lineas.extend(f"• {ioc}" for ioc in iocs_limpios)
        lineas.append("")

    acciones_limpias = _lineas_sin_vinetas(acciones)
    if acciones_limpias:
        lineas.append("⚠️ Acciones recomendadas:")
        lineas.extend(f"• {accion}" for accion in acciones_limpias)
        lineas.append("")

    lineas.append(f"🔍 Riesgo: {normalizar_riesgo(riesgo, severidad)}")
    lineas.append("")
    lineas.append(f"⏳ Respuesta en {_respuesta(severidad)}")
    lineas.append("")
    lineas.append(f"📅 Fecha de la alerta: {fecha_alerta}")
    lineas.append(f"🆔 ID del incidente: {incidente}")
    return "\n".join(lineas).strip()


def _dividir_texto(texto: str, limite: int) -> list[str]:
    """Divide un texto en partes que respetan el límite de Telegram."""
    partes: list[str] = []
    resto = texto

    while len(resto) > limite:
        corte = resto.rfind("\n", 0, limite)
        if corte <= 0:
            corte = resto.rfind(" ", 0, limite)
        if corte <= 0:
            corte = limite

        partes.append(resto[:corte].rstrip())
        resto = resto[corte:].lstrip("\n")

    if resto.strip():
        partes.append(resto)
    return partes


def _construir_payload(
    chat_id: str,
    texto: str,
    parse_mode: str | None,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "chat_id": chat_id,
        "text": texto,
        "disable_web_page_preview": True,
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode
    return payload


def _post_payload(
    token: str,
    payload: dict[str, object],
) -> tuple[requests.Response | None, str | None]:
    try:
        return (
            requests.post(
                _url_envio(token),
                json=payload,
                timeout=_TIMEOUT,
            ),
            None,
        )
    except requests.RequestException as exc:
        return None, f"no se pudo conectar ({exc})"


def _enviar_parte(
    token: str,
    chat_id: str,
    texto: str,
    parse_mode: str | None,
) -> tuple[str | None, str | None, bool]:
    """Envía una parte y devuelve (message_id, error, fallback_usado)."""
    payload = _construir_payload(chat_id, texto, parse_mode)
    respuesta, error = _post_payload(token, payload)
    if error or respuesta is None:
        return None, error or "respuesta vacía", False

    fallback = False
    descripcion = _descripcion_error(respuesta)

    # Si Telegram rechaza el formato, reintentamos una vez en texto plano.
    if (
        respuesta.status_code == 400
        and parse_mode is not None
        and "parse entit" in descripcion.lower()
    ):
        fallback = True
        texto_plano = _a_texto_plano(texto) if parse_mode == "HTML" else texto
        payload = _construir_payload(chat_id, texto_plano, None)
        respuesta, error = _post_payload(token, payload)
        if error or respuesta is None:
            return None, error or "respuesta vacía", True
        descripcion = _descripcion_error(respuesta)

    if respuesta.status_code == 401:
        return None, "token de bot inválido (401).", fallback
    if respuesta.status_code == 403:
        return None, "el bot no tiene permisos o fue bloqueado (403).", fallback
    if respuesta.status_code == 429:
        retry_after = _retry_after(respuesta)
        espera = f"; reintenta en {retry_after}s" if retry_after else ""
        return (
            None,
            f"límite de peticiones alcanzado (429){espera}.",
            fallback,
        )
    if respuesta.status_code == 400:
        return (
            None,
            f"solicitud inválida (400): {descripcion or 'sin descripción'}",
            fallback,
        )
    if respuesta.status_code >= 400:
        return (
            None,
            f"HTTP {respuesta.status_code}: {descripcion or 'sin descripción'}",
            fallback,
        )

    try:
        payload_respuesta = respuesta.json()
    except ValueError:
        return None, "la respuesta no es JSON válido.", fallback

    if not isinstance(payload_respuesta, dict) or not payload_respuesta.get("ok"):
        return (
            None,
            f"Telegram rechazó el mensaje: {descripcion or 'sin descripción'}",
            fallback,
        )

    resultado = payload_respuesta.get("result")
    message_id = resultado.get("message_id") if isinstance(resultado, dict) else None
    return (
        str(message_id) if message_id is not None else "desconocido",
        None,
        fallback,
    )


def _enviar_telegram(
    mensaje: str,
    chat_id: str | None = None,
    parse_mode: Literal["HTML", "MarkdownV2", "plain"] = "plain",
) -> str:
    """Implementación común de envío a Telegram."""
    mensaje = (mensaje or "").strip()
    if not mensaje:
        return "ERROR: el mensaje no puede estar vacío."

    token = config.TELEGRAM_BOT_TOKEN
    destino = (chat_id or config.TELEGRAM_CHAT_ID or "").strip()

    if not token:
        return "ERROR: AGENTE_TELEGRAM_TOKEN no configurado."
    if not destino:
        return "ERROR: no hay chat_id y AGENTE_TELEGRAM_CHAT_ID no está configurado."

    modo = str(parse_mode).strip()
    if modo.lower() == "plain":
        modo_envio: str | None = None
    elif modo in {"HTML", "MarkdownV2"}:
        modo_envio = modo
    else:
        return "ERROR: parse_mode debe ser 'HTML', 'MarkdownV2' o 'plain'."

    formato_eliminado = False
    if len(mensaje) > _MAX_LENGTH:
        if modo_envio is not None:
            mensaje_plano = _a_texto_plano(mensaje)
            if mensaje_plano.strip():
                mensaje = mensaje_plano
            formato_eliminado = True
        partes = _dividir_texto(mensaje, _MAX_LENGTH)
        modo_partes: str | None = None
    else:
        partes = [mensaje]
        modo_partes = modo_envio

    ids: list[str] = []
    fallback_usado = False
    for indice, parte in enumerate(partes, start=1):
        message_id, error, fallback = _enviar_parte(
            token, destino, parte, modo_partes
        )
        if fallback:
            fallback_usado = True
        if error:
            enviados = ", ".join(ids) if ids else "ninguna"
            return (
                f"ERROR al enviar la parte {indice}/{len(partes)}: {error}\n"
                f"Chat: {destino}\n"
                f"Partes enviadas antes del fallo: {enviados}"
            )
        ids.append(message_id or "desconocido")

    formato = modo_partes or "texto plano"
    if fallback_usado:
        formato += " (fallback a texto plano en alguna parte)"

    lineas = [
        "MENSAJE TELEGRAM ENVIADO",
        f"Chat: {destino}",
        f"Partes: {len(partes)}",
        f"IDs: {', '.join(ids)}",
        f"Formato: {formato}",
    ]
    if formato_eliminado:
        lineas.append(
            "Aviso: mensaje demasiado largo; se desactivó el formato enriquecido."
        )
    if fallback_usado:
        lineas.append(
            "Aviso: alguna parte se envió en texto plano porque Telegram "
            "rechazó el formato HTML/MarkdownV2."
        )
    return "\n".join(lineas)


@tool
def enviar_telegram(
    mensaje: str,
    chat_id: str | None = None,
    parse_mode: Literal["HTML", "MarkdownV2", "plain"] = "plain",
) -> str:
    """Envía una notificación genérica del SOC a Telegram.

    Usa esta tool cuando necesites controlar el texto manualmente. Para alertas
    del SOC, usa ``enviar_telegram_alerta``: envía el mensaje completo y añade
    el ID del incidente al final.

    Args:
        mensaje: Texto de la notificación.
        chat_id: Chat de destino. Si se omite, se usa AGENTE_TELEGRAM_CHAT_ID.
        parse_mode: "plain" (por defecto), "HTML" o "MarkdownV2".

    Returns:
        Confirmación con chat, número de partes e IDs de Telegram, o un mensaje
        que empieza por "ERROR:".
    """
    return _enviar_telegram(mensaje, chat_id, parse_mode)


@tool
def enviar_telegram_alerta(
    titulo: str = "",
    iocs: str = "",
    acciones: str = "",
    riesgo: str = "",
    severidad: str = "",
    incident_id: str = "",
    chat_id: str | None = None,
    mensaje: str = "",
    veredicto: str = "",
    tipo: str = "",
    parse_mode: str | None = None,
) -> str:
    """Envía una alerta estructurada a Telegram y añade el ID del incidente.

    Para un verdadero positivo, pasa los campos estructurados:
      - titulo: título corto, por ejemplo "Alerta de conexión maliciosa".
      - iocs: una entrada por línea, por ejemplo "IP: 1.2.3.4 (MALICIOSO)".
        Los IOCs LIMPIO se excluyen automáticamente.
      - acciones: una acción recomendada por línea, sin viñetas.
      - riesgo: ALTO, MEDIO o BAJO.
      - severidad: CRITICA, ALTA, MEDIA o BAJA.

    La tool construye la plantilla exacta y añade al final la fecha de
    procesamiento y el ID del incidente. El tiempo de respuesta se deriva de
    la severidad: CRITICA -> inmediata, ALTA -> 2h, MEDIA -> 24h, BAJA -> revisión.

    Si no se pasan campos estructurados, se usa ``mensaje`` como cuerpo libre
    y se le añade el ID al final. Los parámetros ``veredicto``, ``tipo`` y
    ``parse_mode`` se aceptan por compatibilidad.

    Args:
        titulo: Título del mensaje.
        iocs: IOCs, uno por línea.
        acciones: Acciones recomendadas, una por línea.
        riesgo: Riesgo organizacional.
        severidad: Severidad exacta.
        incident_id: ID del incidente. La fecha de la alerta se deriva de su
            marca temporal. Si se omite, se usa "no indicado" y la fecha actual.
        chat_id: Chat de destino. Si se omite, se usa AGENTE_TELEGRAM_CHAT_ID.
        mensaje: Cuerpo libre para falsos positivos o casos no estructurados.
        veredicto: Ignorado por compatibilidad.
        tipo: Ignorado por compatibilidad.
        parse_mode: Ignorado por compatibilidad; siempre se envía en plano.

    Returns:
        ID del incidente y confirmación de envío, o un mensaje que empieza por
        "ERROR:".
    """
    incidente = " ".join(str(incident_id or "").split()) or "no indicado"
    fecha_alerta = (
        fecha_alerta_desde_incident_id(incidente) or formatear_fecha_alerta()
    )

    usa_estructura = any(
        str(valor or "").strip()
        for valor in (titulo, iocs, acciones, riesgo, severidad)
    )

    if usa_estructura:
        texto = _construir_mensaje_estructurado(
            titulo,
            iocs,
            acciones,
            riesgo,
            severidad,
            incidente,
            fecha_alerta,
        )
    else:
        cuerpo = _a_texto_plano((mensaje or "").strip())
        if not cuerpo:
            return "ERROR: el mensaje no puede estar vacío."

        cuerpo = _quitar_metadatos_duplicados(cuerpo)
        if not cuerpo:
            return (
                "ERROR: el mensaje no puede estar vacío después de quitar "
                "la línea de ID o fecha duplicada."
            )

        texto = (
            f"{cuerpo}\n\n"
            f"📅 Fecha de la alerta: {fecha_alerta}\n"
            f"🆔 ID del incidente: {incidente}"
        )

    resultado = _enviar_telegram(texto, chat_id, "plain")
    if resultado.startswith("ERROR"):
        return resultado
    return f"ID: {incidente}\n{resultado}"


__all__ = ["enviar_telegram", "enviar_telegram_alerta"]
