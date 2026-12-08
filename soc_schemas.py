"""Esquemas de datos del SOC multiagente.

El resultado del supervisor se normaliza a estos modelos para que la API, el
dashboard y cualquier integración externa consuman un JSON estable y versionado
en lugar de depender del texto libre de los agentes.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0"


class IOCResult(BaseModel):
    """Indicador de compromiso con su veredicto combinado."""

    model_config = ConfigDict(extra="forbid")

    valor: str
    tipo: str | None = None
    veredicto: str | None = None


class TriageResult(BaseModel):
    """Resultado del agente filtrador."""

    model_config = ConfigDict(extra="forbid")

    veredicto: str = "REVISION_MANUAL"
    confianza: str | None = None
    resumen: str | None = None
    iocs: list[IOCResult] = Field(default_factory=list)
    evidencia: list[str] = Field(default_factory=list)
    justificacion: str | None = None
    recomendacion: str | None = None


class AnalysisResult(BaseModel):
    """Resultado del agente analista."""

    model_config = ConfigDict(extra="forbid")

    tipo_amenaza: str | None = None
    ttps: list[str] = Field(default_factory=list)
    severidad: str = "NO DETERMINADA"
    justificacion_severidad: str | None = None
    impacto_potencial: str | None = None
    acciones_inmediatas: list[str] = Field(default_factory=list)
    plan_corto_plazo: list[str] = Field(default_factory=list)
    plan_largo_plazo: list[str] = Field(default_factory=list)
    timeline: list[str] = Field(default_factory=list)
    riesgo: str = "NO DETERMINADO"
    vectores_propagacion: str | None = None


class NotificationStatus(BaseModel):
    """Estado de un canal de notificación."""

    model_config = ConfigDict(extra="forbid")

    canal: str
    estado: str = "desconocido"
    destino: str | None = None
    detalle: str | None = None
    message_ids: list[str] = Field(default_factory=list)


class DebugMessage(BaseModel):
    """Mensaje de LangGraph para depuración."""

    model_config = ConfigDict(extra="forbid")

    tipo: str
    nombre: str | None = None
    contenido: str = ""


class DebugInfo(BaseModel):
    """Información opcional de depuración."""

    model_config = ConfigDict(extra="forbid")

    mensajes: list[DebugMessage] = Field(default_factory=list)


class IncidentResult(BaseModel):
    """Resultado completo y estable de un incidente."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    incident_id: str
    estado: str = "completado"
    alerta: str
    fecha_alerta: str
    fecha_iso: str
    thread_id: str | None = None
    duracion_ms: int = 0
    triaje: TriageResult = Field(default_factory=TriageResult)
    analisis: AnalysisResult | None = None
    notificaciones: list[NotificationStatus] = Field(default_factory=list)
    resumen_supervisor: str = ""
    errores: list[str] = Field(default_factory=list)
    advertencias: list[str] = Field(default_factory=list)
    debug: DebugInfo | None = None


# --- Modelos de la API -------------------------------------------------------


class IncidentRequest(BaseModel):
    """Petición para analizar una alerta."""

    model_config = ConfigDict(extra="forbid")

    alerta: str = Field(
        min_length=1,
        description="Texto de la alerta simulada que se quiere analizar.",
    )
    incident_id: str | None = Field(
        default=None,
        max_length=120,
        description=(
            "ID opcional. Si se envía dos veces con el mismo contenido, la "
            "petición es idempotente."
        ),
    )
    incluir_debug: bool = Field(
        default=False,
        description="Incluye los mensajes completos del grafo en el resultado.",
    )


class IncidentAccepted(BaseModel):
    """Respuesta de aceptación de una alerta."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    estado: str
    url: str


class IncidentRecord(BaseModel):
    """Registro persistido de un incidente."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    estado: str
    alerta: str
    created_at: str
    updated_at: str
    error: str | None = None
    resultado: IncidentResult | None = None


class IncidentSummary(BaseModel):
    """Resumen para listados."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    estado: str
    veredicto: str | None = None
    severidad: str | None = None
    riesgo: str | None = None
    created_at: str
    updated_at: str


class IncidentList(BaseModel):
    """Respuesta paginada de incidentes."""

    model_config = ConfigDict(extra="forbid")

    items: list[IncidentSummary] = Field(default_factory=list)
    limit: int
    offset: int


__all__ = [
    "SCHEMA_VERSION",
    "AnalysisResult",
    "DebugInfo",
    "DebugMessage",
    "IOCResult",
    "IncidentAccepted",
    "IncidentList",
    "IncidentRecord",
    "IncidentRequest",
    "IncidentResult",
    "IncidentSummary",
    "NotificationStatus",
    "TriageResult",
]
