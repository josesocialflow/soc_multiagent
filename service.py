"""Capa de servicio: convierte la salida del supervisor en un JSON estable.

El grafo devuelve mensajes de LangChain en texto libre. Aquí se extraen los
campos relevantes (veredicto, severidad, IOCs, acciones y estado de los envíos)
y se construye un ``IncidentResult`` versionado. La API y el dashboard solo
consumen este modelo, nunca el texto crudo de los agentes.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

from fechas import fecha_desde_incident_id, fecha_iso, formatear_fecha_alerta
from ids import generar_incident_id, normalizar_incident_id
from normalizacion import (
    normalizar_riesgo,
    normalizar_severidad,
    normalizar_veredicto,
    sin_acentos,
)
from soc_schemas import (
    AnalysisResult,
    DebugInfo,
    DebugMessage,
    IncidentResult,
    IOCResult,
    NotificationStatus,
    TriageResult,
)

_ETIQUETAS_ANALISIS = [
    "RESUMEN EJECUTIVO",
    "TIPO DE AMENAZA",
    "TTPS",
    "SEVERIDAD",
    "JUSTIFICACION DE SEVERIDAD",
    "IMPACTO POTENCIAL",
    "ACCIONES INMEDIATAS",
    "PLAN A CORTO PLAZO",
    "PLAN A LARGO PLAZO",
    "TIMELINE",
    "RIESGO ORGANIZACIONAL",
    "VECTORES DE PROPAGACION",
]

_ETIQUETAS_TRIAJE = [
    "RESUMEN",
    "VEREDICTO",
    "CONFIANZA",
    "IOCS",
    "EVIDENCIA POR FUENTE",
    "JUSTIFICACION",
    "RECOMENDACION",
]

_NOMBRES_NOTIFICACION = {
    "enviar_email_alerta",
    "enviar_email_soc",
    "enviar_telegram",
    "enviar_telegram_alerta",
}


# --- Utilidades de mensajes -------------------------------------------------


def _texto_mensaje(mensaje: Any) -> str:
    """Extrae el texto de un mensaje de LangChain o de un dict equivalente."""
    if isinstance(mensaje, dict):
        contenido = mensaje.get("content")
    else:
        contenido = getattr(mensaje, "content", None)

    if isinstance(contenido, list):
        partes: list[str] = []
        for parte in contenido:
            if isinstance(parte, dict):
                partes.append(str(parte.get("text", "")))
            else:
                partes.append(str(parte))
        return "".join(partes)

    return str(contenido or "")


def _tipo_mensaje(mensaje: Any) -> str:
    if isinstance(mensaje, dict):
        return str(mensaje.get("type") or mensaje.get("role") or "")
    return str(getattr(mensaje, "type", "") or "")


def _nombre_mensaje(mensaje: Any) -> str | None:
    if isinstance(mensaje, dict):
        nombre = mensaje.get("name")
    else:
        nombre = getattr(mensaje, "name", None)
    return str(nombre) if nombre else None


def _es_ai(tipo: str) -> bool:
    return tipo.lower() in {"ai", "assistant"}


def _sin_acentos_mayus(texto: str) -> str:
    return sin_acentos(texto).upper()


# --- Parsing de etiquetas ---------------------------------------------------


def _linea_clave(linea: str) -> tuple[str, str] | None:
    """Devuelve (CLAVE, valor) de una línea con formato ``CLAVE: valor``."""
    limpia = linea.strip()
    limpia = re.sub(r"^[^\wÁÉÍÓÚÜÑáéíóúüñ]+", "", limpia)
    if ":" not in limpia:
        return None

    clave, valor = limpia.split(":", 1)
    clave_normalizada = re.sub(
        r"\s+", " ", _sin_acentos_mayus(clave)
    ).strip()
    return clave_normalizada, valor.strip()


def _valor_campo(texto: str, etiquetas: Iterable[str]) -> str | None:
    """Devuelve el valor de la primera etiqueta encontrada."""
    buscadas = {_sin_acentos_mayus(etiqueta) for etiqueta in etiquetas}
    for linea in (texto or "").splitlines():
        par = _linea_clave(linea)
        if par is not None and par[0] in buscadas:
            return par[1] or None
    return None


def _limpiar_vineta(linea: str) -> str:
    return re.sub(
        r"^\s*(?:[-*•]|\d+[.)])\s*",
        "",
        linea,
    ).strip()


def _lineas_seccion(
    texto: str,
    etiqueta: str,
    siguientes: Iterable[str],
) -> list[str]:
    """Extrae las líneas de una sección hasta la siguiente etiqueta conocida."""
    lineas = (texto or "").splitlines()
    clave_buscada = _sin_acentos_mayus(etiqueta)
    claves_siguientes = {
        _sin_acentos_mayus(siguiente) for siguiente in siguientes
    }

    inicio: int | None = None
    valores: list[str] = []

    for indice, linea in enumerate(lineas):
        par = _linea_clave(linea)
        if par is not None and par[0] == clave_buscada:
            inicio = indice
            if par[1]:
                valores.append(par[1])
            break

    if inicio is None:
        return []

    for linea in lineas[inicio + 1 :]:
        par = _linea_clave(linea)
        if par is not None and par[0] in claves_siguientes:
            break
        valor = _limpiar_vineta(linea)
        if valor:
            valores.append(valor)

    return [valor for valor in valores if valor]


def _siguientes_analisis(etiqueta: str) -> list[str]:
    try:
        indice = _ETIQUETAS_ANALISIS.index(etiqueta)
    except ValueError:
        return []
    return _ETIQUETAS_ANALISIS[indice + 1 :]


def _siguientes_triaje(etiqueta: str) -> list[str]:
    try:
        indice = _ETIQUETAS_TRIAJE.index(etiqueta)
    except ValueError:
        return []
    return _ETIQUETAS_TRIAJE[indice + 1 :]


# --- Parsing de informes ----------------------------------------------------


def _buscar_informe(
    mensajes: Sequence[Any],
    marcador: str = "",
    requeridos: Iterable[str] = (),
    excluir: Iterable[str] = (),
) -> str:
    """Busca el último mensaje de IA que contiene un informe concreto."""
    marcador_norm = _sin_acentos_mayus(marcador)
    requeridos_norm = [_sin_acentos_mayus(x) for x in requeridos]
    excluir_norm = [_sin_acentos_mayus(x) for x in excluir]

    for mensaje in reversed(mensajes):
        if not _es_ai(_tipo_mensaje(mensaje)):
            continue
        texto = _texto_mensaje(mensaje).strip()
        if not texto:
            continue

        normalizado = _sin_acentos_mayus(texto)
        if any(clave in normalizado for clave in excluir_norm):
            continue
        if marcador_norm and marcador_norm not in normalizado:
            continue
        if all(clave in normalizado for clave in requeridos_norm):
            return texto

    return ""


def _parsear_ioc_linea(linea: str) -> IOCResult:
    """Convierte una línea de IOC en un modelo estructurado."""
    texto = linea.strip()

    # Formato del prompt: "185.220.101.1 (IP): MALICIOSO"
    coincidencia = re.match(
        r"^(?P<valor>.+)\s*\((?P<tipo>[^()]+)\)\s*:\s*(?P<veredicto>.+)$",
        texto,
    )
    if coincidencia is not None:
        return IOCResult(
            valor=coincidencia.group("valor").strip(),
            tipo=coincidencia.group("tipo").strip(),
            veredicto=coincidencia.group("veredicto").strip().upper(),
        )

    # Formato alternativo: "IP: 185.220.101.1 (MALICIOSO)"
    coincidencia = re.match(
        r"^(?P<tipo>[A-Za-zÁÉÍÓÚÜÑáéíóúüñ]+)\s*:\s*"
        r"(?P<valor>.+?)\s*\((?P<veredicto>[^()]+)\)\s*$",
        texto,
    )
    if coincidencia is not None:
        return IOCResult(
            valor=coincidencia.group("valor").strip(),
            tipo=coincidencia.group("tipo").strip(),
            veredicto=coincidencia.group("veredicto").strip().upper(),
        )

    return IOCResult(valor=texto)


def _parsear_triaje(texto: str) -> TriageResult:
    veredicto = (
        normalizar_veredicto(_valor_campo(texto, {"VEREDICTO"}))
        or "REVISION_MANUAL"
    )
    iocs = [
        _parsear_ioc_linea(linea)
        for linea in _lineas_seccion(
            texto, "IOCS", _siguientes_triaje("IOCS")
        )
        if linea.strip()
    ]

    return TriageResult(
        veredicto=veredicto,
        confianza=_valor_campo(texto, {"CONFIANZA"}),
        resumen=_valor_campo(texto, {"RESUMEN"}),
        iocs=iocs,
        evidencia=_lineas_seccion(
            texto,
            "EVIDENCIA POR FUENTE",
            _siguientes_triaje("EVIDENCIA POR FUENTE"),
        ),
        justificacion=_valor_campo(texto, {"JUSTIFICACION"}),
        recomendacion=_valor_campo(texto, {"RECOMENDACION"}),
    )


def _parsear_analisis(texto: str) -> AnalysisResult:
    severidad = (
        normalizar_severidad(_valor_campo(texto, {"SEVERIDAD"}))
        or "NO DETERMINADA"
    )
    riesgo = normalizar_riesgo(
        _valor_campo(texto, {"RIESGO ORGANIZACIONAL", "RIESGO"}),
        severidad,
    )

    return AnalysisResult(
        tipo_amenaza=_valor_campo(texto, {"TIPO DE AMENAZA"})
        or "no indicado",
        ttps=_lineas_seccion(texto, "TTPS", _siguientes_analisis("TTPS")),
        severidad=severidad,
        justificacion_severidad=_valor_campo(
            texto, {"JUSTIFICACION DE SEVERIDAD"}
        ),
        impacto_potencial=_valor_campo(texto, {"IMPACTO POTENCIAL"}),
        acciones_inmediatas=_lineas_seccion(
            texto,
            "ACCIONES INMEDIATAS",
            _siguientes_analisis("ACCIONES INMEDIATAS"),
        ),
        plan_corto_plazo=_lineas_seccion(
            texto,
            "PLAN A CORTO PLAZO",
            _siguientes_analisis("PLAN A CORTO PLAZO"),
        ),
        plan_largo_plazo=_lineas_seccion(
            texto,
            "PLAN A LARGO PLAZO",
            _siguientes_analisis("PLAN A LARGO PLAZO"),
        ),
        timeline=_lineas_seccion(
            texto, "TIMELINE", _siguientes_analisis("TIMELINE")
        ),
        riesgo=riesgo,
        vectores_propagacion=_valor_campo(
            texto, {"VECTORES DE PROPAGACION"}
        ),
    )


# --- Parsing de notificaciones ---------------------------------------------


def _campo_simple(texto: str, etiqueta: str) -> str | None:
    buscada = _sin_acentos_mayus(etiqueta)
    for linea in (texto or "").splitlines():
        if ":" not in linea:
            continue
        clave, valor = linea.split(":", 1)
        if _sin_acentos_mayus(clave.strip()) == buscada:
            limpio = " ".join(valor.split())
            return limpio or None
    return None


def _lista_ids(valor: str | None) -> list[str]:
    if not valor:
        return []
    return [
        parte.strip()
        for parte in re.split(r"[,;]", valor)
        if parte.strip()
    ]


def _parsear_notificaciones(
    mensajes: Sequence[Any],
) -> tuple[list[NotificationStatus], list[str]]:
    """Extrae el estado de email/Telegram de los mensajes de tools."""
    estados: dict[str, NotificationStatus] = {}
    errores: list[str] = []

    for mensaje in mensajes:
        if _tipo_mensaje(mensaje) != "tool":
            continue

        nombre = _nombre_mensaje(mensaje)
        if nombre and nombre not in _NOMBRES_NOTIFICACION:
            # Los errores de tools de análisis son advertencias, no fallos de
            # notificación.
            continue

        texto = _texto_mensaje(mensaje).strip()
        if not texto:
            continue
        bajo = texto.lower()

        if bajo.startswith("error") or "error al enviar" in bajo:
            canal: str | None = None
            if nombre and "email" in nombre:
                canal = "email"
            elif nombre and "telegram" in nombre:
                canal = "telegram"
            elif "correo" in bajo or "email" in bajo:
                canal = "email"
            elif "telegram" in bajo or "chat" in bajo:
                canal = "telegram"

            if canal is not None:
                estados[canal] = NotificationStatus(
                    canal=canal,
                    estado="error",
                    detalle=texto.splitlines()[0][:500],
                )
            else:
                errores.append(texto.splitlines()[0][:500])
            continue

        if "correo enviado" in bajo:
            estados["email"] = NotificationStatus(
                canal="email",
                estado="enviado",
                destino=_campo_simple(texto, "Destinatario"),
                detalle=_campo_simple(texto, "Asunto"),
                message_ids=_lista_ids(_campo_simple(texto, "ID Gmail")),
            )
        elif "mensaje telegram enviado" in bajo:
            estados["telegram"] = NotificationStatus(
                canal="telegram",
                estado="enviado",
                destino=_campo_simple(texto, "Chat"),
                detalle=_campo_simple(texto, "Formato"),
                message_ids=_lista_ids(_campo_simple(texto, "IDs")),
            )

    return [estados[canal] for canal in ("email", "telegram") if canal in estados], errores


def _completar_notificaciones(
    notificaciones: list[NotificationStatus],
    comunicador_texto: str,
) -> None:
    """Usa el informe del comunicador si falta algún canal."""
    presentes = {notificacion.canal for notificacion in notificaciones}

    for canal, etiqueta_estado, etiqueta_ids in (
        ("email", "ESTADO EMAIL", "ID EMAIL"),
        ("telegram", "ESTADO TELEGRAM", "IDS TELEGRAM"),
    ):
        if canal in presentes:
            continue

        estado = _campo_simple(comunicador_texto, etiqueta_estado)
        if not estado:
            continue

        estado_norm = estado.lower()
        if estado_norm.startswith("enviado"):
            estado_final = "enviado"
        elif "error" in estado_norm:
            estado_final = "error"
        elif "no aplica" in estado_norm:
            estado_final = "no_aplica"
        else:
            estado_final = "desconocido"

        notificaciones.append(
            NotificationStatus(
                canal=canal,
                estado=estado_final,
                message_ids=_lista_ids(
                    _campo_simple(comunicador_texto, etiqueta_ids)
                ),
            )
        )


def _advertencias_herramientas(mensajes: Sequence[Any]) -> list[str]:
    """Recoge errores de tools de análisis sin confundirlos con fallos graves."""
    advertencias: list[str] = []

    for mensaje in mensajes:
        if _tipo_mensaje(mensaje) != "tool":
            continue

        nombre = _nombre_mensaje(mensaje)
        if nombre in _NOMBRES_NOTIFICACION:
            continue

        texto = _texto_mensaje(mensaje).strip()
        if not texto:
            continue

        bajo = texto.lower()
        if "correo enviado" in bajo or "mensaje telegram enviado" in bajo:
            continue
        if "error al enviar" in bajo:
            continue

        if bajo.startswith("error"):
            advertencias.append(texto.splitlines()[0][:300])
        else:
            for linea in texto.splitlines():
                if linea.strip().lower().startswith("aviso:"):
                    advertencias.append(linea.strip()[:300])

    return advertencias


def _resumen_supervisor(mensajes: Sequence[Any]) -> str:
    for mensaje in reversed(mensajes):
        if _es_ai(_tipo_mensaje(mensaje)):
            texto = _texto_mensaje(mensaje).strip()
            if texto:
                return texto
    return ""


def _debug(mensajes: Sequence[Any]) -> DebugInfo:
    return DebugInfo(
        mensajes=[
            DebugMessage(
                tipo=_tipo_mensaje(mensaje) or "desconocido",
                nombre=_nombre_mensaje(mensaje),
                contenido=_texto_mensaje(mensaje),
            )
            for mensaje in mensajes
        ]
    )


def _deduplicar(valores: Iterable[str]) -> list[str]:
    vistos: set[str] = set()
    resultado: list[str] = []
    for valor in valores:
        limpio = valor.strip()
        if limpio and limpio not in vistos:
            vistos.add(limpio)
            resultado.append(limpio)
    return resultado


# --- API pública ------------------------------------------------------------


def construir_incidente(
    *,
    alerta: str,
    incident_id: str,
    mensajes: Sequence[Any] | None,
    duracion_ms: int,
    thread_id: str | None = None,
    estado: str = "completado",
    errores_extra: Iterable[str] | None = None,
    incluir_debug: bool = False,
    momento: datetime | None = None,
) -> IncidentResult:
    """Construye un ``IncidentResult`` a partir de los mensajes del supervisor."""
    lista_mensajes = list(mensajes or [])

    triaje_texto = _buscar_informe(
        lista_mensajes, marcador="TRIAJE DE ALERTA", requeridos=("VEREDICTO",)
    )
    if not triaje_texto:
        triaje_texto = _buscar_informe(
            lista_mensajes,
            requeridos=("VEREDICTO", "IOCS"),
            excluir=("COMUNICACION SOC", "ANALISIS DE AMENAZA"),
        )

    analisis_texto = _buscar_informe(
        lista_mensajes,
        marcador="ANALISIS DE AMENAZA",
        requeridos=("SEVERIDAD",),
    )
    if not analisis_texto:
        analisis_texto = _buscar_informe(
            lista_mensajes,
            requeridos=("TIPO DE AMENAZA", "SEVERIDAD"),
            excluir=("COMUNICACION SOC",),
        )

    comunicador_texto = _buscar_informe(
        lista_mensajes, marcador="COMUNICACION SOC"
    )
    if not comunicador_texto:
        comunicador_texto = _buscar_informe(
            lista_mensajes, requeridos=("ESTADO EMAIL",)
        )
    if not comunicador_texto:
        comunicador_texto = _buscar_informe(
            lista_mensajes, requeridos=("ESTADO TELEGRAM",)
        )

    triaje = _parsear_triaje(triaje_texto)
    analisis = _parsear_analisis(analisis_texto) if analisis_texto else None

    notificaciones, errores_notificacion = _parsear_notificaciones(
        lista_mensajes
    )
    _completar_notificaciones(notificaciones, comunicador_texto)

    base = (
        fecha_desde_incident_id(incident_id)
        or momento
        or datetime.now(UTC)
    )

    advertencias = _advertencias_herramientas(lista_mensajes)
    if lista_mensajes and not triaje_texto:
        advertencias.append("No se pudo parsear el informe de triaje.")
    if triaje.veredicto == "VERDADERO_POSITIVO" and analisis is None:
        advertencias.append("No se pudo parsear el informe de análisis.")
    if triaje.veredicto == "VERDADERO_POSITIVO" and not notificaciones:
        advertencias.append("No se registraron notificaciones.")

    return IncidentResult(
        incident_id=incident_id,
        estado=estado,
        alerta=alerta,
        fecha_alerta=formatear_fecha_alerta(base),
        fecha_iso=fecha_iso(base),
        thread_id=thread_id or incident_id,
        duracion_ms=duracion_ms,
        triaje=triaje,
        analisis=analisis,
        notificaciones=notificaciones,
        resumen_supervisor=_resumen_supervisor(lista_mensajes),
        errores=_deduplicar(
            list(errores_extra or []) + errores_notificacion
        ),
        advertencias=_deduplicar(advertencias),
        debug=_debug(lista_mensajes) if incluir_debug else None,
    )


def analizar_incidente(
    alerta: str,
    incident_id: str | None = None,
    thread_id: str | None = None,
    incluir_debug: bool = False,
) -> IncidentResult:
    """Ejecuta el supervisor y devuelve el resultado normalizado.

    El import de ``supervisor`` es perezoso para que la API pueda arrancar (y
    los tests de parsing puedan ejecutarse) sin cargar LangChain ni las APIs
    externas hasta que llega una alerta real.
    """
    inicio_reloj = time.perf_counter()
    inicio_dt = datetime.now(UTC)
    errores: list[str] = []
    mensajes: list[Any] = []
    incidente_final = normalizar_incident_id(incident_id)

    try:
        from supervisor import procesar_alerta

        resultado = procesar_alerta(
            alerta,
            incident_id=incidente_final or None,
            thread_id=thread_id,
        )
        mensajes = list(resultado.get("messages") or [])
        incidente_final = str(
            resultado.get("incident_id") or incidente_final
        ).strip()
    except Exception as exc:  # noqa: BLE001 - se devuelve un resultado de error
        errores.append(f"{type(exc).__name__}: {exc}")

    if not incidente_final:
        incidente_final = generar_incident_id(inicio_dt)

    duracion_ms = int((time.perf_counter() - inicio_reloj) * 1000)

    return construir_incidente(
        alerta=alerta,
        incident_id=incidente_final,
        mensajes=mensajes,
        duracion_ms=duracion_ms,
        thread_id=thread_id or incidente_final,
        estado="error" if errores else "completado",
        errores_extra=errores,
        incluir_debug=incluir_debug,
        momento=inicio_dt,
    )


__all__ = ["analizar_incidente", "construir_incidente"]
