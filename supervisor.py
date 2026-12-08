"""Supervisor del SOC multiagente.

Coordina el flujo:
    filtrador -> (verdadero positivo) analista -> comunicador
    filtrador -> (falso positivo o revisión manual) comunicador
 
No ejecuta alertas al importarse. Para procesar una alerta manualmente, usa
``procesar_alerta``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast

from langchain_core.runnables import RunnableConfig
from langgraph_supervisor import create_supervisor

from agents import AGENTS, llm
from fechas import formatear_fecha_alerta
from ids import generar_incident_id, normalizar_incident_id

SUPERVISOR_PROMPT = """Eres el supervisor de un SOC multiagente. Coordinas tres agentes especializados:

- filtrador: extrae y enriquece los IOCs de la alerta y decide si es un verdadero positivo, un falso positivo o si requiere revisión manual.
- analista: analiza únicamente los verdaderos positivos, evalúa la severidad y propone mitigaciones.
- comunicador: envía la notificación por email y/o Telegram y confirma el resultado.

TU FUNCIÓN:
Solo enrutar y supervisar. No analizas IOCs, no evalúas amenazas y no envías mensajes: esas tareas son de los agentes.

REGLAS DE ROUTING:
1. Toda alerta empieza en filtrador.
2. Cuando el filtrador entregue su informe, lee el campo VEREDICTO:
   - VERDADERO_POSITIVO: delega en analista.
   - FALSO_POSITIVO: delega en comunicador.
   - REVISION_MANUAL: delega en comunicador.
   - Si el veredicto no está claro o falta, trátalo como REVISION_MANUAL y delega en comunicador.
3. No delegues en analista si el veredicto no es VERDADERO_POSITIVO.
4. Después del analista, delega en comunicador.
5. Después del comunicador, responde con un resumen final y termina. No vuelvas a delegar.
6. No repitas agentes ni llames a varios agentes en paralelo.
7. No cambies el veredicto del filtrador ni la severidad del analista.
8. Los agentes reciben el historial de mensajes anterior. No resumas ni sustituyas sus informes; no inventes datos.
9. Si un agente devuelve un error o un informe incompleto, no inventes: delega en comunicador indicando revisión manual o termina con el error.
10. No pidas confirmación al usuario; el flujo es automático.
11. El ID del incidente aparece en la primera línea de la alerta como "ID DEL INCIDENTE: ...". Consérvalo exacto en el resumen final. No lo cambies ni lo inventes.

SECUENCIAS VÁLIDAS:
- VERDADERO_POSITIVO: filtrador -> analista -> comunicador -> FIN.
- FALSO_POSITIVO: filtrador -> comunicador -> FIN.
- REVISION_MANUAL: filtrador -> comunicador -> FIN.

RESPONSABILIDADES:
- El filtrador decide el veredicto.
- El analista decide la severidad y las mitigaciones.
- El comunicador envía y confirma.
- El supervisor solo enruta y resume.

FORMATO DEL RESUMEN FINAL:
📌 SUPERVISIÓN COMPLETADA
ID: [ID del incidente]
VEREDICTO: [veredicto]
SEVERIDAD: [severidad o "no aplica"]
ACCIONES: [resumen de lo realizado]
ESTADO DE COMUNICACIÓN: [resumen del envío]"""

supervisor_graph = create_supervisor(
    agents=cast(Any, AGENTS),
    model=llm,
    prompt=SUPERVISOR_PROMPT,
    supervisor_name="supervisor",
    output_mode="last_message",
    parallel_tool_calls=False,
    add_handoff_messages=True,
    add_handoff_back_messages=True,
)

supervisor = supervisor_graph.compile()


def procesar_alerta(
    alerta: str,
    incident_id: str | None = None,
    thread_id: str | None = None,
) -> dict:
    """Procesa una alerta simulada con el supervisor.

    ADVERTENCIA: el flujo puede enviar emails y mensajes de Telegram reales.

    Args:
        alerta: Texto de la alerta que se quiere analizar.
        incident_id: Identificador de incidente existente. Si se omite o está
            vacío, se genera uno con ``generar_incident_id``.
        thread_id: Identificador de ejecución de LangGraph. Si se omite, se usa
            el ID del incidente.

    Returns:
        Estado final devuelto por LangGraph, con la lista de mensajes y la clave
        adicional ``incident_id``.
    """
    if not alerta or not alerta.strip():
        raise ValueError("La alerta no puede estar vacía.")

    ahora = datetime.now(UTC)
    incidente = normalizar_incident_id(incident_id)
    if not incidente:
        incidente = generar_incident_id(ahora)
    fecha_alerta = formatear_fecha_alerta(ahora)

    mensaje = (
        f"ID DEL INCIDENTE: {incidente}\n"
        f"FECHA DE PROCESAMIENTO: {fecha_alerta}\n"
        "---\n"
        f"{alerta.strip()}"
    )

    config: RunnableConfig = {
        "recursion_limit": 50,
        "configurable": {"thread_id": thread_id or incidente},
    }

    resultado = supervisor.invoke(
        {"messages": [{"role": "user", "content": mensaje}]},
        config=config,
    )
    if isinstance(resultado, dict):
        resultado["incident_id"] = incidente
    return resultado


__all__ = [
    "SUPERVISOR_PROMPT",
    "generar_incident_id",
    "procesar_alerta",
    "supervisor",
    "supervisor_graph",
]
