"""Datos de ejemplo para los tests (sin llamadas a APIs externas)."""

from __future__ import annotations

INCIDENT_ID = "SOC-20261207-181901-8bf01f49"

TRIAJE = f"""📊 TRIAJE DE ALERTA
ID: {INCIDENT_ID}
RESUMEN: Conexión desde una IP maliciosa hacia un dominio sospechoso.
VEREDICTO: VERDADERO_POSITIVO
CONFIANZA: ALTA
IOCS:
- 185.220.101.1 (IP): MALICIOSO
- evil.com (dominio): SOSPECHOSO
- http://evil.com/payload (URL): PARCIAL
- d41d8cd98f00b204e9800998ecf8427e (hash): LIMPIO
EVIDENCIA POR FUENTE:
- VirusTotal: 12/70 detecciones para la IP
- AbuseIPDB: 100% de abuso
JUSTIFICACIÓN: La IP está confirmada como maliciosa.
RECOMENDACIÓN: Analizar la amenaza."""

ANALISIS = f"""🎯 ANÁLISIS DE AMENAZA
ID: {INCIDENT_ID}
RESUMEN EJECUTIVO: Intento de descarga de payload desde un C2.
TIPO DE AMENAZA: Malware
TTPs:
- T1071 Application Layer Protocol
SEVERIDAD: ALTA
JUSTIFICACIÓN DE SEVERIDAD: C2 confirmado y descarga de payload.
IMPACTO POTENCIAL: Endpoint comprometido.
ACCIONES INMEDIATAS:
- Bloquear la IP en el firewall
- Aislar el endpoint afectado
PLAN A CORTO PLAZO:
- Revisar los logs DNS
PLAN A LARGO PLAZO:
- Segmentar la red
TIMELINE:
- 0-2h bloqueo y aislamiento
⚠️ RIESGO ORGANIZACIONAL: ALTO
📈 VECTORES DE PROPAGACIÓN: Movimiento lateral por SMB"""

COMUNICADOR = f"""📨 COMUNICACIÓN SOC
ID: {INCIDENT_ID}
VEREDICTO: VERDADERO_POSITIVO
CANALES: email, telegram
DESTINATARIOS: soc@example.com / 8802909984
ASUNTO: ⚠️ ALTO - Malware - {INCIDENT_ID} - Respuesta en 2h
ESTADO EMAIL: enviado
ID EMAIL: abc123
ESTADO TELEGRAM: enviado
IDS TELEGRAM: 39
RESULTADO: Notificaciones enviadas."""

TOOL_EMAIL = f"""ASUNTO: ⚠️ ALTO - Malware - {INCIDENT_ID} - Respuesta en 2h
ID: {INCIDENT_ID}
CORREO ENVIADO
Destinatario: soc@example.com
Asunto: ⚠️ ALTO - Malware - {INCIDENT_ID} - Respuesta en 2h
ID Gmail: abc123"""

TOOL_TELEGRAM = f"""ID: {INCIDENT_ID}
MENSAJE TELEGRAM ENVIADO
Chat: 8802909984
Partes: 1
IDs: 39
Formato: texto plano"""

SUPERVISOR = f"""📌 SUPERVISIÓN COMPLETADA
ID: {INCIDENT_ID}
VEREDICTO: VERDADERO_POSITIVO
SEVERIDAD: ALTA
ACCIONES: Análisis y notificación completados.
ESTADO DE COMUNICACIÓN: email y telegram enviados."""


def mensajes_completos() -> list[dict]:
    return [
        {"type": "human", "content": "Alerta EDR"},
        {"type": "ai", "name": "filtrador", "content": TRIAJE},
        {"type": "ai", "name": "analista", "content": ANALISIS},
        {"type": "tool", "name": "enviar_email_alerta", "content": TOOL_EMAIL},
        {
            "type": "tool",
            "name": "enviar_telegram_alerta",
            "content": TOOL_TELEGRAM,
        },
        {"type": "ai", "name": "comunicador", "content": COMUNICADOR},
        {"type": "ai", "name": "supervisor", "content": SUPERVISOR},
    ]
