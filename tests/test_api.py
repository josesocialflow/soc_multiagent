"""Tests de la API FastAPI con el supervisor mockeado (sin red)."""

from __future__ import annotations

from fastapi.testclient import TestClient

import app as app_module
import service
from service import construir_incidente
from tests.helpers import INCIDENT_ID, mensajes_completos


def _fake_analizar(alerta, incident_id=None, thread_id=None, incluir_debug=False):
    return construir_incidente(
        alerta=alerta,
        incident_id=incident_id or INCIDENT_ID,
        mensajes=mensajes_completos(),
        duracion_ms=1,
        thread_id=thread_id,
        incluir_debug=incluir_debug,
    )


def test_flujo_completo_de_la_api(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "api.db"))
    llamadas: list[str | None] = []

    def fake(alerta, incident_id=None, thread_id=None, incluir_debug=False):
        llamadas.append(incident_id)
        return _fake_analizar(alerta, incident_id, thread_id, incluir_debug)

    monkeypatch.setattr(service, "analizar_incidente", fake)

    with TestClient(app_module.app) as cliente:
        respuesta = cliente.post(
            "/v1/incidents",
            json={"alerta": "Alerta EDR de prueba", "incident_id": INCIDENT_ID},
        )
        assert respuesta.status_code == 202
        assert respuesta.json()["incident_id"] == INCIDENT_ID
        assert respuesta.json()["estado"] == "en_cola"

        # La BackgroundTask se ejecuta antes de que TestClient devuelva.
        detalle = cliente.get(f"/v1/incidents/{INCIDENT_ID}")
        assert detalle.status_code == 200
        cuerpo = detalle.json()
        assert cuerpo["estado"] == "completado"
        assert cuerpo["resultado"]["triaje"]["veredicto"] == (
            "VERDADERO_POSITIVO"
        )
        assert cuerpo["resultado"]["analisis"]["severidad"] == "ALTA"
        assert cuerpo["resultado"]["schema_version"] == "1.0"

        # Reenvío idéntico: idempotente, no vuelve a analizar.
        repetida = cliente.post(
            "/v1/incidents",
            json={"alerta": "Alerta EDR de prueba", "incident_id": INCIDENT_ID},
        )
        assert repetida.status_code == 200
        assert len(llamadas) == 1

        # Mismo ID con otra alerta: conflicto.
        conflicto = cliente.post(
            "/v1/incidents",
            json={"alerta": "Otra alerta", "incident_id": INCIDENT_ID},
        )
        assert conflicto.status_code == 409

        listado = cliente.get("/v1/incidents")
        assert listado.status_code == 200
        items = listado.json()["items"]
        assert len(items) == 1
        assert items[0]["veredicto"] == "VERDADERO_POSITIVO"
        assert items[0]["severidad"] == "ALTA"


def test_api_genera_id_si_no_se_envia(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "api2.db"))
    monkeypatch.setattr(service, "analizar_incidente", _fake_analizar)

    with TestClient(app_module.app) as cliente:
        respuesta = cliente.post(
            "/v1/incidents", json={"alerta": "Alerta sin ID"}
        )
        assert respuesta.status_code == 202
        incident_id = respuesta.json()["incident_id"]
        assert incident_id.startswith("SOC-")

        detalle = cliente.get(f"/v1/incidents/{incident_id}")
        assert detalle.status_code == 200
        assert detalle.json()["estado"] == "completado"


def test_api_validaciones(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "api3.db"))

    with TestClient(app_module.app) as cliente:
        assert cliente.get("/health").status_code == 200
        assert cliente.get("/v1/incidents/NO-EXISTE").status_code == 404
        assert (
            cliente.post("/v1/incidents", json={"alerta": ""}).status_code
            == 422
        )
        assert (
            cliente.post(
                "/v1/incidents", json={"alerta": "x", "campo_extra": 1}
            ).status_code
            == 422
        )
