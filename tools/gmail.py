"""Notificaciones por correo electrónico usando Gmail."""

from __future__ import annotations

import base64
import re
import threading
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path
from typing import cast

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from langchain_core.tools import tool

from config import config
from fechas import fecha_alerta_desde_incident_id, formatear_fecha_alerta

from .asuntos import construir_asunto_alerta, normalizar_severidad

# ``gmail.compose`` permite enviar mensajes y es el scope que ya tiene
# autorizado el token existente. Si prefieres mínimo privilegio, cambia a
# "https://www.googleapis.com/auth/gmail.send" (requiere reautorizar).
GMAIL_SCOPES = ["https://www.googleapis.com/auth/gmail.compose"]

_GMAIL_SERVICE = None
_GMAIL_LOCK = threading.Lock()
_GMAIL_SEND_LOCK = threading.Lock()


def _ruta_config(valor: str | None) -> Path | None:
    """Resuelve una ruta del .env, admitiendo rutas relativas al módulo."""
    if not valor:
        return None
    ruta = Path(valor).expanduser()
    if not ruta.is_absolute():
        ruta = Path(__file__).resolve().parent.parent / ruta
    return ruta


def _credenciales_gmail() -> Credentials:
    """Obtiene credenciales OAuth, refrescando o autorizando si hace falta."""
    token_path = _ruta_config(config.GMAIL_TOKEN_FILE)
    client_path = _ruta_config(config.GOOGLE_CREDENTIALS_FILE)

    if client_path is None or not client_path.exists():
        raise FileNotFoundError(
            "No existe el fichero de credenciales OAuth de Google "
            "(GOOGLE_CREDENTIALS_FILE)."
        )

    creds: Credentials | None = None

    if token_path is not None and token_path.exists():
        try:
            creds = cast(
                Credentials,
                Credentials.from_authorized_user_file(
                    str(token_path), GMAIL_SCOPES
                ),
            )
        except (ValueError, OSError):
            creds = None

        # Un token de otro proyecto o con otros permisos no sirve.
        if (
            creds is not None
            and creds.scopes
            and not set(GMAIL_SCOPES).issubset(set(creds.scopes))
        ):
            creds = None

    if creds is not None and creds.expired and creds.refresh_token:
        try:
            creds.refresh(Request())
            if token_path is not None:
                token_path.write_text(creds.to_json(), encoding="utf-8")
        except Exception:  # noqa: BLE001 - refresh revocado: se reautoriza
            creds = None

    if creds is None or not creds.valid:
        flow = InstalledAppFlow.from_client_secrets_file(
            str(client_path), GMAIL_SCOPES
        )
        creds = cast(Credentials, flow.run_local_server(port=0))
        if token_path is not None:
            token_path.write_text(creds.to_json(), encoding="utf-8")

    if creds is None:
        raise RuntimeError("No se pudieron obtener credenciales de Gmail.")
    return creds


def _servicio_gmail():
    """Cliente de Gmail, creado una sola vez por proceso (con lock)."""
    global _GMAIL_SERVICE
    if _GMAIL_SERVICE is None:
        with _GMAIL_LOCK:
            if _GMAIL_SERVICE is None:
                _GMAIL_SERVICE = build(
                    "gmail",
                    "v1",
                    credentials=_credenciales_gmail(),
                    cache_discovery=False,
                )
    return _GMAIL_SERVICE


def _parece_html(texto: str) -> bool:
    """Detecta etiquetas HTML habituales sin confundir comparaciones con ``<``."""
    return bool(
        re.search(
            r"<\s*(html|body|div|p|br|h[1-6]|table|ul|ol|li|strong|em|a)\b",
            texto,
            flags=re.IGNORECASE,
        )
    )


def _agregar_metadatos_al_cuerpo(
    cuerpo: str,
    incident_id: str,
    fecha_alerta: str,
) -> str:
    """Añade la fecha de procesamiento y el ID si no están ya presentes."""
    incidente = " ".join(str(incident_id or "").split()) or "no indicado"
    fecha = (
        " ".join(str(fecha_alerta or "").split())
        or fecha_alerta_desde_incident_id(incidente)
        or formatear_fecha_alerta()
    )

    falta_id = incidente.lower() not in cuerpo.lower()
    falta_fecha = fecha.lower() not in cuerpo.lower()
    if not falta_id and not falta_fecha:
        return cuerpo

    if _parece_html(cuerpo):
        bloques = []
        if falta_fecha:
            bloques.append(
                f"<p><strong>📅 Fecha de la alerta:</strong> {fecha}</p>"
            )
        if falta_id:
            bloques.append(
                f"<p><strong>🆔 ID del incidente:</strong> {incidente}</p>"
            )
        bloque = '<hr style="margin: 20px 0;">' + "".join(bloques)

        if re.search(r"</body\s*>", cuerpo, flags=re.IGNORECASE):
            return re.sub(
                r"</body\s*>",
                f"{bloque}</body>",
                cuerpo,
                count=1,
                flags=re.IGNORECASE,
            )
        if re.search(r"</html\s*>", cuerpo, flags=re.IGNORECASE):
            return re.sub(
                r"</html\s*>",
                f"{bloque}</html>",
                cuerpo,
                count=1,
                flags=re.IGNORECASE,
            )
        return f"{cuerpo}\n{bloque}"

    lineas = []
    if falta_fecha:
        lineas.append(f"📅 Fecha de la alerta: {fecha}")
    if falta_id:
        lineas.append(f"🆔 ID del incidente: {incidente}")
    return f"{cuerpo}\n\n---\n" + "\n".join(lineas)


def _enviar_email(
    asunto: str,
    cuerpo: str,
    destinatario: str | None = None,
) -> str:
    """Implementación común de envío de email."""
    destino = (destinatario or config.SOC_EMAIL_RECIPIENT or "").strip()
    asunto = asunto.strip()
    cuerpo = cuerpo.strip()

    if not destino:
        return "ERROR: no hay destinatario y SOC_EMAIL_RECIPIENT no está configurado."
    if "@" not in parseaddr(destino)[1]:
        return f"ERROR: destinatario no válido: {destino}"
    if not asunto:
        return "ERROR: el asunto no puede estar vacío."
    if not cuerpo:
        return "ERROR: el cuerpo del mensaje no puede estar vacío."

    mensaje = EmailMessage()
    mensaje["To"] = destino
    remitente = (config.SOC_EMAIL_SENDER or "").strip()
    if remitente:
        mensaje["From"] = remitente
    mensaje["Subject"] = asunto

    if _parece_html(cuerpo):
        # Alternativa en texto plano por si el cliente no renderiza HTML.
        mensaje.set_content(
            "Este mensaje contiene formato HTML. Ábrelo en un cliente compatible."
        )
        mensaje.add_alternative(cuerpo, subtype="html")
    else:
        mensaje.set_content(cuerpo)

    try:
        servicio = _servicio_gmail()
        raw = base64.urlsafe_b64encode(mensaje.as_bytes()).decode("ascii")
        # El cliente de Google no garantiza seguridad de hilos: serializamos
        # el envío para evitar corrupciones con peticiones concurrentes.
        with _GMAIL_SEND_LOCK:
            enviado = (
                servicio.users()
                .messages()
                .send(userId="me", body={"raw": raw})
                .execute()
            )
    except Exception as exc:  # noqa: BLE001 - una tool nunca debe romper al agente
        return f"ERROR al enviar el correo: {exc}"

    return (
        "CORREO ENVIADO\n"
        f"Destinatario: {destino}\n"
        f"Asunto: {asunto}\n"
        f"ID Gmail: {enviado.get('id', 'desconocido')}"
    )


@tool
def enviar_email_soc(
    asunto: str,
    cuerpo: str,
    destinatario: str | None = None,
) -> str:
    """Envía una notificación del SOC por correo electrónico usando Gmail.

    Usa esta tool cuando necesites controlar el asunto manualmente. Para
    alertas del SOC, usa ``enviar_email_alerta``: genera el asunto exacto a
    partir de la severidad, el tipo y el ID del incidente.

    Args:
        asunto: Asunto del correo.
        cuerpo: Contenido del mensaje. Puede ser texto plano o HTML.
        destinatario: Dirección de destino. Si se omite, se usa
            SOC_EMAIL_RECIPIENT.

    Returns:
        Confirmación del envío con destinatario, asunto e ID de Gmail, o un
        mensaje que empieza por "ERROR:" si no se pudo enviar.
    """
    return _enviar_email(asunto, cuerpo, destinatario)


@tool
def enviar_email_alerta(
    severidad: str = "",
    tipo: str = "no indicado",
    incident_id: str = "",
    cuerpo: str = "",
    destinatario: str | None = None,
    asunto: str | None = None,
) -> str:
    """Envía un email de alerta con asunto generado automáticamente.

    El asunto se construye en código a partir de la severidad, el tipo y el ID
    del incidente. No lo escribas ni lo parafrasees.

    Args:
        severidad: Severidad exacta: CRITICA, ALTA, MEDIA o BAJA. No es el
            riesgo organizacional. Si se omite, se usa un asunto genérico.
        tipo: Tipo de amenaza.
        incident_id: ID del incidente.
        cuerpo: Cuerpo del email. Puede ser texto plano o HTML.
        destinatario: Dirección de destino. Si se omite, se usa
            SOC_EMAIL_RECIPIENT.
        asunto: Parámetro ignorado por compatibilidad. El asunto siempre se
            genera automáticamente.

    Returns:
        Resultado con el asunto exacto y la confirmación de envío, o un mensaje
        que empieza por "ERROR:".
    """
    incidente = " ".join(str(incident_id or "").split()) or "no indicado"

    cuerpo = (cuerpo or "").strip()
    if not cuerpo:
        return "ERROR: el cuerpo del mensaje no puede estar vacío."

    asunto_generado = construir_asunto_alerta(severidad, tipo, incidente)
    aviso = ""
    if normalizar_severidad(severidad) is None:
        aviso = (
            "Aviso: severidad no indicada o no válida; "
            "se usó un asunto genérico.\n"
        )

    fecha_alerta = (
        fecha_alerta_desde_incident_id(incidente) or formatear_fecha_alerta()
    )
    cuerpo_con_metadatos = _agregar_metadatos_al_cuerpo(
        cuerpo, incidente, fecha_alerta
    )
    resultado = _enviar_email(
        asunto_generado, cuerpo_con_metadatos, destinatario
    )
    if resultado.startswith("ERROR"):
        return resultado
    return (
        f"ASUNTO: {asunto_generado}\n"
        f"ID: {incidente}\n"
        f"{aviso}{resultado}"
    )


__all__ = ["enviar_email_alerta", "enviar_email_soc"]
