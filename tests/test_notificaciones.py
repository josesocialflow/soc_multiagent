"""Tests de las plantillas exactas de email y Telegram.

Se mockean los envíos: no se toca Gmail ni la API de Telegram.
"""

from __future__ import annotations

from tools import gmail, telegram
from tools.gmail import enviar_email_alerta
from tools.telegram import enviar_telegram_alerta

INCIDENT_ID = "SOC-20261207-181901-8bf01f49"


def test_telegram_plantilla_y_fecha_desde_id(monkeypatch) -> None:
    capturado: dict[str, str] = {}

    def fake_enviar(mensaje, chat_id=None, parse_mode="plain"):
        capturado["mensaje"] = mensaje
        capturado["chat_id"] = chat_id or ""
        return "MENSAJE TELEGRAM ENVIADO\nChat: 1\nPartes: 1\nIDs: 39\nFormato: texto plano"

    monkeypatch.setattr(telegram, "_enviar_telegram", fake_enviar)

    salida = enviar_telegram_alerta.invoke(
        {
            "titulo": "Alerta de conexión maliciosa",
            "iocs": (
                "IP: 185.220.101.1 (MALICIOSO)\n"
                "Dominio: evil.com (SOSPECHOSO)\n"
                "URL: http://evil.com/payload (PARCIAL)\n"
                "hash: d41d8cd98f00b204e9800998ecf8427e (LIMPIO)"
            ),
            "acciones": (
                "Bloquear la IP en el firewall\n"
                "Monitorear tráfico hacia evil.com"
            ),
            "riesgo": "ALTO",
            "severidad": "ALTA",
            "incident_id": INCIDENT_ID,
        }
    )

    mensaje = capturado["mensaje"]
    assert mensaje.startswith("🚨 Alerta de conexión maliciosa")
    assert "• IP: 185.220.101.1 (MALICIOSO)" in mensaje
    assert "LIMPIO" not in mensaje
    assert "🔍 Riesgo: ALTO" in mensaje
    assert "⏳ Respuesta en 2h" in mensaje
    assert "📅 Fecha de la alerta: 07/12/2026 18:19 UTC" in mensaje
    assert f"🆔 ID del incidente: {INCIDENT_ID}" in mensaje
    assert INCIDENT_ID in salida


def test_email_asunto_y_metadatos(monkeypatch) -> None:
    capturado: dict[str, str] = {}

    def fake_enviar(asunto, cuerpo, destinatario=None):
        capturado["asunto"] = asunto
        capturado["cuerpo"] = cuerpo
        capturado["destinatario"] = destinatario or ""
        return "CORREO ENVIADO\nDestinatario: soc@example.com\nAsunto: x\nID Gmail: abc123"

    monkeypatch.setattr(gmail, "_enviar_email", fake_enviar)

    salida = enviar_email_alerta.invoke(
        {
            "severidad": "ALTA",
            "tipo": "Malware",
            "incident_id": INCIDENT_ID,
            "cuerpo": "<html><body><h2>Alerta</h2><p>Contenido</p></body></html>",
        }
    )

    assert capturado["asunto"] == (
        f"⚠️ ALTO - Malware - {INCIDENT_ID} - Respuesta en 2h"
    )
    assert "07/12/2026 18:19 UTC" in capturado["cuerpo"]
    assert INCIDENT_ID in capturado["cuerpo"]
    assert capturado["cuerpo"].index(INCIDENT_ID) < capturado["cuerpo"].index(
        "</body>"
    )
    assert "CORREO ENVIADO" in salida
