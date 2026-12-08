"""Herramientas de integración del SOC multiagente.

Este paquete no contiene lógica de negocio: solo construye y expone las
herramientas que consumen los agentes.

Contrato común:
- Todas las tools devuelven un ``str`` legible por el LLM.
- Nunca propagan excepciones: los fallos se devuelven como ``"ERROR: ..."``.
- No realizan llamadas de red al importar el paquete (Gmail se inicializa de
  forma perezosa en el primer envío).
"""

from config import config

from .abuseipdb import consultar_abuseipdb
from .enriquecimiento import enriquecer_ioc
from .gmail import enviar_email_alerta, enviar_email_soc
from .ioc import extraer_iocs, validar_ioc
from .metadefender import consultar_metadefender
from .reputacion import evaluar_reputacion_web
from .tavily import search_tool
from .telegram import enviar_telegram, enviar_telegram_alerta
from .virustotal import virustotal_checker

# Falla en el import si falta alguna API key crítica.
config.validate_required_config()

# Herramientas de análisis y enriquecimiento.
ANALYSIS_TOOLS = [
    search_tool,
    extraer_iocs,
    validar_ioc,
    enriquecer_ioc,
    virustotal_checker,
    consultar_abuseipdb,
    consultar_metadefender,
    evaluar_reputacion_web,
]

# Herramientas de notificación.
NOTIFICATION_TOOLS = [enviar_email_alerta, enviar_telegram_alerta]

ALL_TOOLS = ANALYSIS_TOOLS + NOTIFICATION_TOOLS

__all__ = [
    "ALL_TOOLS",
    "ANALYSIS_TOOLS",
    "NOTIFICATION_TOOLS",
    "consultar_abuseipdb",
    "consultar_metadefender",
    "enriquecer_ioc",
    "enviar_email_alerta",
    "enviar_email_soc",
    "enviar_telegram",
    "enviar_telegram_alerta",
    "evaluar_reputacion_web",
    "extraer_iocs",
    "search_tool",
    "validar_ioc",
    "virustotal_checker",
]
