"""API HTTP del SOC multiagente.

Expone el supervisor como un servicio asíncrono:

- ``POST /v1/incidents`` acepta la alerta y responde 202 con el ID.
- ``GET /v1/incidents/{id}`` devuelve el estado y el JSON del incidente.
- ``GET /v1/incidents`` lista los incidentes más recientes.

La ejecución del grafo se hace en ``BackgroundTasks`` para no bloquear la
petición HTTP. SQLite con WAL y el estado ``en_cola``/``en_proceso`` evitan que
la misma alerta se procese dos veces.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse

import service
import storage
from ids import generar_incident_id, normalizar_incident_id
from soc_schemas import (
    SCHEMA_VERSION,
    IncidentAccepted,
    IncidentList,
    IncidentRecord,
    IncidentRequest,
    IncidentSummary,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    storage.init_db()
    yield


app = FastAPI(
    title="SOC Multiagent API",
    description=(
        "Centro de seguridad multiagente: filtra alertas, analiza verdaderos "
        "positivos y notifica por email y Telegram."
    ),
    version=SCHEMA_VERSION,
    lifespan=lifespan,
)


def _registro(incident_id: str) -> IncidentRecord | None:
    datos = storage.obtener_incidente(incident_id)
    if datos is None:
        return None
    return IncidentRecord(
        incident_id=datos["incident_id"],
        estado=datos["estado"],
        alerta=datos["alerta"],
        created_at=datos["created_at"],
        updated_at=datos["updated_at"],
        error=datos.get("error"),
        resultado=datos.get("resultado"),
    )


def _respuesta_existente(registro: IncidentRecord) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content=registro.model_dump(mode="json"),
    )


def _responder_existente(
    registro: IncidentRecord,
    alerta: str,
    background_tasks: BackgroundTasks,
    incluir_debug: bool,
) -> Any:
    """Devuelve el incidente existente o lo reencola si quedó atascado."""
    if registro.estado == "en_cola" or (
        registro.estado == "en_proceso"
        and storage.reactivar_incidente(registro.incident_id)
    ):
        background_tasks.add_task(
            _procesar_en_segundo_plano,
            registro.incident_id,
            alerta,
            incluir_debug,
        )
        return IncidentAccepted(
            incident_id=registro.incident_id,
            estado="en_cola",
            url=f"/v1/incidents/{registro.incident_id}",
        )
    return _respuesta_existente(registro)


def _procesar_en_segundo_plano(
    incident_id: str,
    alerta: str,
    incluir_debug: bool,
) -> None:
    """Ejecuta el supervisor y persiste el resultado."""
    if not storage.reclamar_incidente(incident_id):
        # Otra ejecución lo reclamó o ya terminó: no se duplica el análisis.
        return

    try:
        resultado = service.analizar_incidente(
            alerta,
            incident_id=incident_id,
            incluir_debug=incluir_debug,
        )
        storage.guardar_resultado(
            incident_id,
            resultado,
            estado=resultado.estado,
        )
    except Exception as exc:  # noqa: BLE001 - el incidente debe quedar marcado
        storage.guardar_error(
            incident_id,
            f"{type(exc).__name__}: {exc}",
        )


@app.get("/health", tags=["sistema"])
def health() -> dict[str, Any]:
    """Comprobación básica de vida."""
    return {"status": "ok", "schema_version": SCHEMA_VERSION}


@app.post(
    "/v1/incidents",
    status_code=202,
    response_model=IncidentAccepted,
    responses={
        200: {
            "description": "El incidente ya existía (petición idempotente).",
            "model": IncidentRecord,
        },
        409: {"description": "El ID ya existe con otro contenido."},
    },
    tags=["incidentes"],
)
def crear_incidente(
    payload: IncidentRequest,
    background_tasks: BackgroundTasks,
) -> Any:
    """Acepta una alerta y lanza su análisis en segundo plano."""
    alerta = payload.alerta.strip()
    if not alerta:
        raise HTTPException(
            status_code=422, detail="La alerta no puede estar vacía."
        )

    incident_id = (
        normalizar_incident_id(payload.incident_id) or generar_incident_id()
    )

    existente = _registro(incident_id)
    if existente is not None:
        if existente.alerta.strip() != alerta:
            raise HTTPException(
                status_code=409,
                detail=(
                    "El ID de incidente ya existe con un contenido distinto. "
                    "Usa otro ID o envía exactamente la misma alerta."
                ),
            )

        # Si quedó en cola o se atascó en proceso, se reintenta sin duplicar:
        # ``reclamar_incidente`` garantiza que solo una ejecución lo procese.
        return _responder_existente(
            existente, alerta, background_tasks, payload.incluir_debug
        )

    creado = storage.crear_incidente(incident_id, alerta)
    if not creado:
        # Carrera entre dos peticiones con el mismo ID: gana una, la otra lee.
        existente = _registro(incident_id)
        if existente is None:
            raise HTTPException(
                status_code=503,
                detail="No se pudo registrar el incidente; reintenta.",
            )
        if existente.alerta.strip() != alerta:
            raise HTTPException(
                status_code=409,
                detail="El ID de incidente ya existe con otro contenido.",
            )
        return _responder_existente(
            existente, alerta, background_tasks, payload.incluir_debug
        )

    background_tasks.add_task(
        _procesar_en_segundo_plano,
        incident_id,
        alerta,
        payload.incluir_debug,
    )

    return IncidentAccepted(
        incident_id=incident_id,
        estado="en_cola",
        url=f"/v1/incidents/{incident_id}",
    )


@app.get(
    "/v1/incidents/{incident_id}",
    response_model=IncidentRecord,
    responses={404: {"description": "Incidente no encontrado."}},
    tags=["incidentes"],
)
def obtener_incidente(incident_id: str) -> IncidentRecord:
    """Devuelve el estado y el resultado de un incidente."""
    registro = _registro(incident_id)
    if registro is None:
        raise HTTPException(
            status_code=404, detail="Incidente no encontrado."
        )
    return registro


@app.get(
    "/v1/incidents",
    response_model=IncidentList,
    tags=["incidentes"],
)
def listar_incidentes(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> IncidentList:
    """Lista incidentes de más reciente a más antiguo."""
    filas = storage.listar_incidentes(limit=limit, offset=offset)
    return IncidentList(
        items=[IncidentSummary(**fila) for fila in filas],
        limit=limit,
        offset=offset,
    )


__all__ = ["app"]
