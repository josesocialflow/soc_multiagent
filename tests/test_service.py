"""Tests del parser que convierte mensajes del supervisor en JSON."""

from __future__ import annotations

import sys
import types
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from normalizacion import normalizar_riesgo, normalizar_severidad
from service import analizar_incidente, construir_incidente
from soc_schemas import SCHEMA_VERSION
from tests.helpers import (
    INCIDENT_ID,
    TOOL_TELEGRAM,
    TRIAJE,
    mensajes_completos,
)


def test_construir_incidente_completo() -> None:
    resultado = construir_incidente(
        alerta="Alerta EDR de prueba",
        incident_id=INCIDENT_ID,
        mensajes=mensajes_completos(),
        duracion_ms=1234,
    )

    assert resultado.schema_version == SCHEMA_VERSION
    assert resultado.incident_id == INCIDENT_ID
    assert resultado.estado == "completado"
    assert resultado.fecha_alerta == "07/12/2026 18:19 UTC"
    assert resultado.fecha_iso.startswith("2026-12-07T18:19:01")

    assert resultado.triaje.veredicto == "VERDADERO_POSITIVO"
    assert resultado.triaje.confianza == "ALTA"
    assert len(resultado.triaje.iocs) == 4
    assert resultado.triaje.iocs[0].valor == "185.220.101.1"
    assert resultado.triaje.iocs[0].tipo == "IP"
    assert resultado.triaje.iocs[0].veredicto == "MALICIOSO"
    assert resultado.triaje.iocs[2].veredicto == "PARCIAL"

    assert resultado.analisis is not None
    assert resultado.analisis.tipo_amenaza == "Malware"
    assert resultado.analisis.severidad == "ALTA"
    assert resultado.analisis.riesgo == "ALTO"
    assert "Bloquear la IP en el firewall" in (
        resultado.analisis.acciones_inmediatas
    )
    assert resultado.analisis.ttps == ["T1071 Application Layer Protocol"]

    canales = {n.canal: n for n in resultado.notificaciones}
    assert canales["email"].estado == "enviado"
    assert canales["email"].destino == "soc@example.com"
    assert canales["email"].message_ids == ["abc123"]
    assert canales["telegram"].estado == "enviado"
    assert canales["telegram"].destino == "8802909984"
    assert canales["telegram"].message_ids == ["39"]

    assert "SUPERVISIÓN COMPLETADA" in resultado.resumen_supervisor
    assert resultado.errores == []
    assert resultado.debug is None


def test_construir_incidente_falso_positivo() -> None:
    triaje = TRIAJE.replace(
        "VEREDICTO: VERDADERO_POSITIVO", "VEREDICTO: FALSO_POSITIVO"
    )
    comunicador = """📨 COMUNICACIÓN SOC
ID: SOC-20261207-181901-8bf01f49
VEREDICTO: FALSO_POSITIVO
CANALES: telegram
ESTADO EMAIL: no aplica
ESTADO TELEGRAM: enviado
IDS TELEGRAM: 40
RESULTADO: Aviso enviado."""

    resultado = construir_incidente(
        alerta="Alerta benigna",
        incident_id=INCIDENT_ID,
        mensajes=[
            {"type": "ai", "name": "filtrador", "content": triaje},
            {
                "type": "tool",
                "name": "enviar_telegram_alerta",
                "content": TOOL_TELEGRAM,
            },
            {"type": "ai", "name": "comunicador", "content": comunicador},
        ],
        duracion_ms=10,
    )

    assert resultado.triaje.veredicto == "FALSO_POSITIVO"
    assert resultado.analisis is None
    canales = {n.canal: n for n in resultado.notificaciones}
    assert canales["email"].estado == "no_aplica"
    assert canales["telegram"].estado == "enviado"


def test_construir_incidente_con_error() -> None:
    resultado = construir_incidente(
        alerta="Alerta",
        incident_id=INCIDENT_ID,
        mensajes=[],
        duracion_ms=5,
        estado="error",
        errores_extra=["RuntimeError: fallo simulado"],
    )

    assert resultado.estado == "error"
    assert "RuntimeError: fallo simulado" in resultado.errores
    assert resultado.triaje.veredicto == "REVISION_MANUAL"
    assert resultado.analisis is None


def test_errores_de_tools_no_marcan_el_incidente_como_fallido() -> None:
    mensajes = [
        {
            "type": "ai",
            "name": "filtrador",
            "content": TRIAJE,
        },
        {
            "type": "tool",
            "name": "virustotal_checker",
            "content": "ERROR VirusTotal (ip): cuota agotada",
        },
        {
            "type": "tool",
            "name": "enviar_telegram_alerta",
            "content": (
                "ERROR al enviar la parte 1/1: límite de peticiones "
                "alcanzado (429)\nChat: 8802909984"
            ),
        },
    ]

    resultado = construir_incidente(
        alerta="Alerta",
        incident_id=INCIDENT_ID,
        mensajes=mensajes,
        duracion_ms=1,
    )

    assert resultado.errores == []
    assert any("VirusTotal" in aviso for aviso in resultado.advertencias)
    canales = {n.canal: n for n in resultado.notificaciones}
    assert canales["telegram"].estado == "error"


def test_normalizacion_de_alias() -> None:
    assert normalizar_severidad("ALTO") == "ALTA"
    assert normalizar_severidad("CRÍTICO") == "CRITICA"
    assert normalizar_severidad("media") == "MEDIA"
    assert normalizar_riesgo("ALTA", "ALTA") == "ALTO"
    assert normalizar_riesgo("", "MEDIA") == "MEDIO"
    assert normalizar_riesgo("", "") == "NO DETERMINADO"


def test_analizar_incidente_invoca_supervisor(monkeypatch) -> None:
    fake: Any = types.ModuleType("supervisor")

    def procesar_alerta(alerta, incident_id=None, thread_id=None):
        return {
            "messages": mensajes_completos(),
            "incident_id": incident_id or INCIDENT_ID,
        }

    fake.procesar_alerta = procesar_alerta
    monkeypatch.setitem(sys.modules, "supervisor", fake)

    resultado = analizar_incidente("Alerta", incident_id=INCIDENT_ID)

    assert resultado.estado == "completado"
    assert resultado.incident_id == INCIDENT_ID
    assert resultado.triaje.veredicto == "VERDADERO_POSITIVO"
    assert resultado.duracion_ms >= 0


def test_analizar_incidente_captura_error(monkeypatch) -> None:
    fake: Any = types.ModuleType("supervisor")

    def procesar_alerta(alerta, incident_id=None, thread_id=None):
        raise RuntimeError("fallo simulado")

    fake.procesar_alerta = procesar_alerta
    monkeypatch.setitem(sys.modules, "supervisor", fake)

    resultado = analizar_incidente("Alerta", incident_id=INCIDENT_ID)

    assert resultado.estado == "error"
    assert any("fallo simulado" in error for error in resultado.errores)


def test_concurrencia_no_mezcla_ids_ni_fechas(monkeypatch) -> None:
    fake: Any = types.ModuleType("supervisor")

    def procesar_alerta(alerta, incident_id=None, thread_id=None):
        return {
            "messages": mensajes_completos(),
            "incident_id": incident_id,
        }

    fake.procesar_alerta = procesar_alerta
    monkeypatch.setitem(sys.modules, "supervisor", fake)

    ids = [
        f"SOC-20261207-1{hora}1901-0000000{hora}" for hora in range(10)
    ]

    def ejecutar(incident_id: str):
        return analizar_incidente("Alerta", incident_id=incident_id)

    with ThreadPoolExecutor(max_workers=10) as ejecutor:
        resultados = list(ejecutor.map(ejecutar, ids))

    for incident_id, resultado in zip(ids, resultados):
        assert resultado.incident_id == incident_id
        hora = incident_id[13:15].lstrip("0") or "0"
        assert resultado.fecha_alerta.startswith(f"07/12/2026 {hora}:19")
