"""Tests de persistencia y concurrencia con SQLite."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import storage
from service import construir_incidente
from tests.helpers import INCIDENT_ID, mensajes_completos


def _usar_db_temporal(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "incidents.db"))
    storage.init_db()


def test_crear_reclamar_y_guardar(tmp_path, monkeypatch) -> None:
    _usar_db_temporal(tmp_path, monkeypatch)

    assert storage.crear_incidente(INCIDENT_ID, "Alerta") is True
    assert storage.crear_incidente(INCIDENT_ID, "Alerta") is False
    assert storage.reclamar_incidente(INCIDENT_ID) is True
    assert storage.reclamar_incidente(INCIDENT_ID) is False

    resultado = construir_incidente(
        alerta="Alerta",
        incident_id=INCIDENT_ID,
        mensajes=mensajes_completos(),
        duracion_ms=42,
    )
    storage.guardar_resultado(INCIDENT_ID, resultado)

    registro = storage.obtener_incidente(INCIDENT_ID)
    assert registro is not None
    assert registro["estado"] == "completado"
    assert registro["veredicto"] == "VERDADERO_POSITIVO"
    assert registro["severidad"] == "ALTA"
    assert registro["riesgo"] == "ALTO"
    assert registro["resultado"]["triaje"]["veredicto"] == "VERDADERO_POSITIVO"

    listado = storage.listar_incidentes()
    assert len(listado) == 1
    assert listado[0]["incident_id"] == INCIDENT_ID


def test_reactivar_solo_incidentes_atascados(tmp_path, monkeypatch) -> None:
    _usar_db_temporal(tmp_path, monkeypatch)
    storage.crear_incidente(INCIDENT_ID, "Alerta")
    storage.reclamar_incidente(INCIDENT_ID)

    # Recién reclamado: no se reactiva.
    assert storage.reactivar_incidente(INCIDENT_ID) is False

    # Simulamos que quedó atascado hace horas.
    with storage._conexion() as conexion:
        conexion.execute(
            "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
            ("2000-01-01T00:00:00+00:00", INCIDENT_ID),
        )

    assert storage.reactivar_incidente(INCIDENT_ID) is True
    assert storage.reclamar_incidente(INCIDENT_ID) is True


def test_creacion_concurrente_solo_una_gana(tmp_path, monkeypatch) -> None:
    _usar_db_temporal(tmp_path, monkeypatch)

    with ThreadPoolExecutor(max_workers=16) as ejecutor:
        creados = list(
            ejecutor.map(
                lambda _: storage.crear_incidente(INCIDENT_ID, "Alerta"),
                range(32),
            )
        )

    assert sum(creados) == 1


def test_reclamo_concurrente_solo_una_gana(tmp_path, monkeypatch) -> None:
    _usar_db_temporal(tmp_path, monkeypatch)
    storage.crear_incidente(INCIDENT_ID, "Alerta")

    with ThreadPoolExecutor(max_workers=16) as ejecutor:
        reclamados = list(
            ejecutor.map(
                lambda _: storage.reclamar_incidente(INCIDENT_ID),
                range(32),
            )
        )

    assert sum(reclamados) == 1


def test_incidentes_distintos_no_se_mezclan(tmp_path, monkeypatch) -> None:
    _usar_db_temporal(tmp_path, monkeypatch)

    ids = [f"SOC-20261207-18190{i}-0000000{i}" for i in range(8)]
    with ThreadPoolExecutor(max_workers=8) as ejecutor:
        resultados = list(
            ejecutor.map(
                lambda incident_id: storage.crear_incidente(
                    incident_id, f"Alerta {incident_id}"
                ),
                ids,
            )
        )

    assert all(resultados)
    assert len(storage.listar_incidentes()) == 8
