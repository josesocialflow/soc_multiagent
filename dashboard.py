"""Dashboard Streamlit para lanzar y monitorizar incidentes del SOC multiagente.

Solo habla HTTP con ``app.py`` (no importa el supervisor ni LangChain), de modo
que la API sigue siendo la única puerta de entrada al sistema multiagente.

Uso:
    streamlit run dashboard.py
"""

from __future__ import annotations

import json
import os
import time
from datetime import UTC, datetime, timedelta

import requests
import streamlit as st

API_POR_DEFECTO = os.getenv("SOC_API_URL", "http://localhost:8000").rstrip("/")
ESTADOS_FINALES = {"completado", "error"}
ESTADOS_ACTIVOS = {"en_cola", "en_proceso"}

st.set_page_config(
    page_title="SOC Multiagente",
    page_icon="🛡️",
    layout="wide",
)

# --- Estado de sesión -------------------------------------------------------

if "processing_alerts" not in st.session_state:
    st.session_state.processing_alerts = {}
if "resultados" not in st.session_state:
    st.session_state.resultados = {}
if "hist_detalle" not in st.session_state:
    st.session_state.hist_detalle = {}
if "ultimo_incidente" not in st.session_state:
    st.session_state.ultimo_incidente = None
if "ver_detalle" not in st.session_state:
    st.session_state.ver_detalle = None
if "last_refresh" not in st.session_state:
    st.session_state.last_refresh = datetime.now(UTC)
if "auto_refresh" not in st.session_state:
    st.session_state.auto_refresh = True


# --- Utilidades HTTP --------------------------------------------------------

def _api() -> str:
    return st.sidebar.text_input(
        "URL de la API", value=API_POR_DEFECTO
    ).rstrip("/")


def _health(api: str) -> tuple[bool, dict | None]:
    try:
        respuesta = requests.get(f"{api}/health", timeout=5)
    except requests.RequestException:
        return False, None
    if respuesta.status_code != 200:
        return False, None
    try:
        return True, respuesta.json()
    except ValueError:
        return False, None


def _listar(api: str, limit: int = 200) -> list[dict]:
    try:
        respuesta = requests.get(
            f"{api}/v1/incidents", params={"limit": limit}, timeout=10
        )
        respuesta.raise_for_status()
        datos = respuesta.json()
    except (requests.RequestException, ValueError):
        return []
    return datos.get("items") or []


def _consultar(
    api: str, incident_id: str, *, mostrar_error: bool = False
) -> dict | None:
    try:
        respuesta = requests.get(
            f"{api}/v1/incidents/{incident_id}", timeout=10
        )
    except requests.RequestException as exc:
        if mostrar_error:
            st.error(f"No se pudo consultar el incidente: {exc}")
        return None
    if respuesta.status_code == 404:
        return None
    if respuesta.status_code >= 400:
        if mostrar_error:
            st.error(
                f"Error {respuesta.status_code} al consultar el incidente."
            )
        return None
    try:
        return respuesta.json()
    except ValueError:
        return None


# --- Utilidades de formato --------------------------------------------------

def _parse_timestamp(valor: str | None) -> datetime | None:
    if not valor:
        return None
    try:
        momento = datetime.fromisoformat(valor)
    except ValueError:
        return None
    if momento.tzinfo is None:
        momento = momento.replace(tzinfo=UTC)
    return momento


def _formatear_timestamp(valor: str | None) -> str:
    momento = _parse_timestamp(valor)
    if momento is None:
        return valor or "—"
    return momento.astimezone().strftime("%H:%M:%S - %d/%m/%Y")


def _contar_ultima_hora(items: list[dict]) -> int:
    limite = datetime.now(UTC) - timedelta(hours=1)
    total = 0
    for item in items:
        momento = _parse_timestamp(item.get("created_at"))
        if momento is not None and momento >= limite:
            total += 1
    return total


def _icono_estado(estado: str) -> str:
    return {
        "completado": "✅",
        "error": "❌",
        "en_proceso": "⚙️",
        "en_cola": "🕓",
    }.get(estado, "❔")


def _fase_texto(estado: str, segundos: int) -> str:
    if estado == "en_cola":
        return "🕓 En cola"
    if segundos < 30:
        return "🔍 Analizando IOCs"
    if segundos < 60:
        return "🛡️ Evaluando amenazas"
    if segundos < 90:
        return "📧 Preparando notificación"
    return "⏳ Finalizando…"


# --- Construcción de la alerta ---------------------------------------------

def _construir_alerta(
    tipo: str,
    severidad: str,
    fuente: str,
    ip_origen: str,
    ip_destino: str,
    url: str,
    hash_archivo: str,
    descripcion: str,
) -> str:
    """Compone el texto libre ``alerta`` a partir del formulario."""

    lineas = [
        "Alerta de seguridad detectada:",
        f"- Tipo de amenaza: {tipo}",
        f"- Severidad declarada: {severidad}",
        f"- Fuente: {fuente or 'dashboard'}",
    ]
    campos = (
        ("IP origen", ip_origen),
        ("IP destino", ip_destino),
        ("URL sospechosa", url),
        ("Hash de archivo", hash_archivo),
        ("Descripción", descripcion),
    )
    for etiqueta, valor in campos:
        limpio = " ".join(valor.split())
        if limpio:
            lineas.append(f"- {etiqueta}: {limpio}")
    return "\n".join(lineas)


# --- Render del resultado ---------------------------------------------------

def _mostrar_resultado(detalle: dict, key_prefix: str = "") -> None:
    resultado = detalle.get("resultado")
    if not resultado:
        st.warning(
            f"El incidente está en estado **{detalle.get('estado')}** y aún "
            "no tiene resultado."
        )
        if detalle.get("error"):
            st.code(detalle["error"])
        return

    triaje = resultado.get("triaje") or {}
    analisis = resultado.get("analisis") or {}
    columnas = st.columns(4)
    columnas[0].metric("Veredicto", triaje.get("veredicto", "—"))
    columnas[1].metric("Severidad", analisis.get("severidad", "—"))
    columnas[2].metric("Riesgo", analisis.get("riesgo", "—"))
    columnas[3].metric("Duración", f"{resultado.get('duracion_ms', 0)} ms")
    st.caption(
        f"ID: `{resultado.get('incident_id')}` · "
        f"Fecha: {resultado.get('fecha_alerta')} · "
        f"Estado: {resultado.get('estado')}"
    )

    pestanas = st.tabs(
        ["Resumen", "IOCs", "Acciones", "Notificaciones", "JSON"]
    )

    with pestanas[0]:
        if triaje.get("resumen"):
            st.markdown(f"**Triaje:** {triaje['resumen']}")
        if triaje.get("justificacion"):
            st.markdown(f"**Justificación:** {triaje['justificacion']}")
        if analisis.get("impacto_potencial"):
            st.markdown(f"**Impacto:** {analisis['impacto_potencial']}")
        if resultado.get("resumen_supervisor"):
            st.markdown("---")
            st.markdown(resultado["resumen_supervisor"])
        if resultado.get("errores"):
            st.error("\n".join(resultado["errores"]))
        if resultado.get("advertencias"):
            with st.expander("Advertencias de herramientas"):
                st.code("\n".join(resultado["advertencias"]))

    with pestanas[1]:
        iocs = triaje.get("iocs") or []
        if iocs:
            st.dataframe(iocs, use_container_width=True, hide_index=True)
        else:
            st.info("No se extrajeron IOCs.")

    with pestanas[2]:
        acciones = analisis.get("acciones_inmediatas") or []
        if acciones:
            st.markdown("\n".join(f"- {accion}" for accion in acciones))
        else:
            st.info("No hay acciones recomendadas.")
        for titulo, clave in (
            ("Plan a corto plazo", "plan_corto_plazo"),
            ("Plan a largo plazo", "plan_largo_plazo"),
            ("Timeline", "timeline"),
        ):
            valores = analisis.get(clave) or []
            if valores:
                with st.expander(titulo):
                    st.markdown(
                        "\n".join(f"- {valor}" for valor in valores)
                    )

    with pestanas[3]:
        notificaciones = resultado.get("notificaciones") or []
        if notificaciones:
            st.dataframe(
                notificaciones, use_container_width=True, hide_index=True
            )
        else:
            st.info("No se registraron notificaciones.")

    with pestanas[4]:
        st.download_button(
            "Descargar JSON",
            data=json.dumps(resultado, ensure_ascii=False, indent=2),
            file_name=f"{resultado.get('incident_id', 'incidente')}.json",
            mime="application/json",
            key=f"descargar_{key_prefix}",
        )
        st.json(resultado)


# --- Secciones del dashboard ------------------------------------------------

def _cabecera() -> None:
    st.title("🛡️ SOC Multiagente")
    st.caption(
        "Centro de seguridad multiagente: triaje, análisis y notificación."
    )
    col1, col2, col3 = st.columns([2, 1, 1])
    with col1:
        st.markdown(
            "**Última actualización:** "
            f"{st.session_state.last_refresh.strftime('%H:%M:%S UTC')}"
        )
    with col2:
        if st.button("🔄 Actualizar ahora", key="refresh_manual"):
            st.session_state.last_refresh = datetime.now(UTC)
            st.rerun()
    with col3:
        st.toggle("🔄 Auto-refresh", key="auto_refresh")


def _estado_sistema(
    api: str,
    items: list[dict],
    online: bool,
    health: dict | None,
) -> None:
    st.subheader("🌐 Estado del sistema")

    total = len(items)
    completados = sum(1 for i in items if i.get("estado") == "completado")
    activos = sum(1 for i in items if i.get("estado") in ESTADOS_ACTIVOS)
    errores = sum(1 for i in items if i.get("estado") == "error")
    nueva_hora = _contar_ultima_hora(items)

    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        if online:
            st.metric("🖥️ Servidor", "ONLINE", delta="✅")
        else:
            st.metric(
                "🖥️ Servidor", "OFFLINE", delta="❌", delta_color="inverse"
            )
    with col2:
        st.metric(
            "📊 Total incidentes",
            f"{total}",
            delta=f"+{nueva_hora} última hora",
        )
    with col3:
        st.metric(
            "✅ Completados",
            f"{completados}",
            delta=f"{completados}/{total}" if total else "0",
        )
    with col4:
        st.metric(
            "⚙️ Procesando", f"{activos}", delta="🔄" if activos else ""
        )
    with col5:
        st.metric("❌ Errores", f"{errores}", delta="⚠️" if errores else "")

    if health:
        with st.expander("📋 Detalles del estado"):
            col1, col2 = st.columns(2)
            with col1:
                st.write(
                    "**Estado:** "
                    f"{str(health.get('status', '—')).upper()}"
                )
                st.write(
                    "**Versión de esquema:** "
                    f"{health.get('schema_version', '—')}"
                )
            with col2:
                st.write(f"**API:** {api}")
                st.write(f"**Incidentes cargados:** {total}")
    else:
        st.warning(
            "No se pudo contactar con la API. Comprueba que esté en marcha "
            "(`uvicorn app:app --reload`)."
        )


def _formulario(api: str) -> None:
    st.subheader("🚨 Centro de análisis de amenazas")

    with st.form("nueva_alerta"):
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**📋 Información básica**")
            tipo = st.selectbox(
                "Tipo de amenaza",
                [
                    "Malware Detection",
                    "Phishing Attempt",
                    "Unauthorized Access",
                    "Port Scan",
                    "Suspicious Activity",
                    "Otro",
                ],
            )
            severidad = st.selectbox(
                "Severidad declarada",
                ["Critical", "High", "Medium", "Low"],
            )
            fuente = st.text_input("Fuente / sensor", value="dashboard")
        with col2:
            st.markdown("**🔍 Indicadores (IOCs)**")
            ip_origen = st.text_input(
                "IP origen", placeholder="ej: 192.168.1.100"
            )
            ip_destino = st.text_input(
                "IP destino (opcional)", placeholder="ej: 10.0.0.5"
            )
            url = st.text_input(
                "URL sospechosa (opcional)",
                placeholder="ej: hxxp://malicious-site.com",
            )

        hash_archivo = st.text_input(
            "Hash de archivo (opcional)",
            placeholder="SHA256 / MD5 / SHA1",
        )
        descripcion = st.text_area(
            "Descripción del incidente",
            height=120,
            placeholder="Describe la actividad sospechosa detectada…",
        )

        col3, col4 = st.columns(2)
        with col3:
            incident_id = st.text_input(
                "ID del incidente (opcional; idempotente)"
            )
        with col4:
            incluir_debug = st.checkbox(
                "Incluir mensajes del grafo (debug)", value=False
            )

        enviado = st.form_submit_button(
            "🚀 Iniciar análisis", type="primary", use_container_width=True
        )

    if not enviado:
        return

    if not any(
        valor.strip()
        for valor in (
            ip_origen,
            ip_destino,
            url,
            hash_archivo,
            descripcion,
        )
    ):
        st.error(
            "⚠️ Indica al menos un IOC (IP, URL o hash) o una descripción."
        )
        return

    alerta = _construir_alerta(
        tipo,
        severidad,
        fuente,
        ip_origen,
        ip_destino,
        url,
        hash_archivo,
        descripcion,
    )
    payload: dict = {"alerta": alerta, "incluir_debug": incluir_debug}
    if incident_id.strip():
        payload["incident_id"] = incident_id.strip()

    try:
        respuesta = requests.post(
            f"{api}/v1/incidents", json=payload, timeout=30
        )
    except requests.RequestException as exc:
        st.error(f"No se pudo contactar con la API: {exc}")
        return

    if respuesta.status_code == 409:
        st.error(
            "Ese ID ya existe con otra alerta. Usa otro ID o el mismo texto."
        )
        return
    if respuesta.status_code == 422:
        st.error("La alerta no es válida. Revisa los datos introducidos.")
        return
    if respuesta.status_code >= 400:
        st.error(f"Error {respuesta.status_code}: {respuesta.text}")
        return

    try:
        datos = respuesta.json()
    except ValueError:
        st.error("Respuesta no válida de la API.")
        return

    incidente = datos.get("incident_id")
    if not incidente:
        st.error("La API no devolvió un ID de incidente.")
        return

    st.session_state.ultimo_incidente = incidente
    if respuesta.status_code == 200 and datos.get("resultado"):
        st.session_state.resultados[incidente] = datos
        st.session_state.ver_detalle = incidente
        st.success(f"✅ El incidente `{incidente}` ya existía con resultado.")
        return

    st.session_state.processing_alerts[incidente] = {
        "start_time": datetime.now(UTC),
        "tipo": tipo,
        "severidad": severidad,
    }
    st.session_state.ver_detalle = incidente
    st.success(f"✅ Análisis iniciado: `{incidente}`")
    st.info(
        "El monitor de abajo se actualizará automáticamente si el "
        "auto-refresh está activo."
    )


def _monitor(api: str) -> None:
    st.subheader("📊 Monitor de análisis")

    processing = st.session_state.processing_alerts
    ahora = datetime.now(UTC)
    detalles_activos: dict[str, dict | None] = {}

    for incidente in list(processing):
        detalle = _consultar(api, incidente)
        if detalle is None:
            detalles_activos[incidente] = None
            continue
        if detalle.get("estado") in ESTADOS_FINALES:
            st.session_state.resultados[incidente] = detalle
            processing.pop(incidente, None)
        else:
            detalles_activos[incidente] = detalle

    if not processing and not st.session_state.resultados:
        st.info(
            "No hay análisis en curso. Lanza una alerta desde el formulario."
        )
        return

    if processing:
        st.markdown("**En progreso**")
        for incidente, info in processing.items():
            detalle = detalles_activos.get(incidente)
            estado = (detalle or {}).get("estado", "en_cola")
            transcurrido = int(
                (ahora - info["start_time"]).total_seconds()
            )
            proporcion = min(transcurrido / 90, 1.0)
            col1, col2, col3 = st.columns([2, 2, 2])
            with col1:
                st.markdown(f"🎯 **{incidente}**")
                st.caption(
                    f"{info.get('tipo')} · {info.get('severidad')}"
                )
            with col2:
                st.progress(
                    proporcion,
                    text=f"⏱️ {transcurrido}s · {estado}",
                )
            with col3:
                st.caption(_fase_texto(estado, transcurrido))
    else:
        st.caption("No hay análisis en curso.")

    if st.session_state.resultados:
        st.markdown("**Resultados recientes**")
        recientes = list(st.session_state.resultados.items())[-5:]
        for incidente, detalle in recientes:
            resultado = detalle.get("resultado") or {}
            triaje = resultado.get("triaje") or {}
            analisis = resultado.get("analisis") or {}
            col1, col2, col3, col4 = st.columns([3, 2, 2, 1])
            with col1:
                icono = _icono_estado(detalle.get("estado", ""))
                st.markdown(f"{icono} **{incidente}**")
            with col2:
                st.caption(f"Veredicto: {triaje.get('veredicto') or '—'}")
            with col3:
                st.caption(
                    f"Severidad: {analisis.get('severidad') or '—'}"
                )
            with col4:
                if st.button("Ver detalle", key=f"ver_{incidente}"):
                    st.session_state.ver_detalle = incidente

    seleccionado = st.session_state.ver_detalle
    if seleccionado in st.session_state.resultados:
        st.markdown("---")
        _mostrar_resultado(
            st.session_state.resultados[seleccionado],
            key_prefix=f"mon_{seleccionado}",
        )


def _historial(api: str, items: list[dict]) -> None:
    st.subheader("📈 Historial de incidentes")

    if not items:
        st.info("📭 No hay incidentes registrados todavía.")
        return

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        estado_sel = st.selectbox(
            "Estado",
            ["Todos", "completado", "error", "en_proceso", "en_cola"],
            key="filtro_estado",
        )
    with col2:
        periodo = st.selectbox(
            "Período",
            ["Todo", "Última hora", "Últimas 24h", "Última semana"],
            key="filtro_periodo",
        )
    with col3:
        limite = st.number_input(
            "Mostrar últimos",
            min_value=5,
            max_value=200,
            value=10,
            step=5,
            key="filtro_limite",
        )
    with col4:
        orden = st.selectbox(
            "Orden",
            ["Más recientes", "Más antiguos"],
            key="filtro_orden",
        )

    filtrados = list(items)
    if estado_sel != "Todos":
        filtrados = [
            item
            for item in filtrados
            if item.get("estado") == estado_sel
        ]

    ahora = datetime.now(UTC)
    corte: datetime | None = None
    if periodo == "Última hora":
        corte = ahora - timedelta(hours=1)
    elif periodo == "Últimas 24h":
        corte = ahora - timedelta(days=1)
    elif periodo == "Última semana":
        corte = ahora - timedelta(weeks=1)

    minimo = datetime.min.replace(tzinfo=UTC)
    if corte is not None:
        filtrados = [
            item
            for item in filtrados
            if (_parse_timestamp(item.get("created_at")) or minimo) >= corte
        ]

    filtrados.sort(
        key=lambda item: (
            _parse_timestamp(item.get("created_at")) or minimo
        ),
        reverse=orden == "Más recientes",
    )
    filtrados = filtrados[: int(limite)]

    st.write(f"**Mostrando {len(filtrados)} incidentes**")

    for item in filtrados:
        incidente = item.get("incident_id", "—")
        estado = item.get("estado", "desconocido")
        titulo = (
            f"{_icono_estado(estado)} {incidente} · "
            f"{_formatear_timestamp(item.get('created_at'))} · {estado}"
        )
        with st.expander(titulo):
            col1, col2, col3 = st.columns(3)
            with col1:
                st.markdown("**📊 Estado**")
                st.write(f"Estado: {estado.upper()}")
                st.write(
                    "Actualizado: "
                    f"{_formatear_timestamp(item.get('updated_at'))}"
                )
            with col2:
                st.markdown("**🔍 Análisis**")
                st.write(f"Veredicto: {item.get('veredicto') or '—'}")
                st.write(f"Severidad: {item.get('severidad') or '—'}")
                st.write(f"Riesgo: {item.get('riesgo') or '—'}")
            with col3:
                st.markdown("**🆔 Incidente**")
                st.write(f"ID: `{incidente}`")
                st.write(
                    "Creado: "
                    f"{_formatear_timestamp(item.get('created_at'))}"
                )

            if st.button(
                "📋 Cargar detalle completo",
                key=f"hist_{incidente}",
            ):
                detalle = _consultar(api, incidente, mostrar_error=True)
                if detalle:
                    st.session_state.hist_detalle[incidente] = detalle

            if incidente in st.session_state.hist_detalle:
                _mostrar_resultado(
                    st.session_state.hist_detalle[incidente],
                    key_prefix=f"hist_{incidente}",
                )


def main() -> None:
    api = _api()
    online, health = _health(api)
    items = _listar(api)

    _cabecera()
    st.markdown("---")
    _estado_sistema(api, items, online, health)
    st.markdown("---")
    _formulario(api)
    st.markdown("---")
    _monitor(api)
    st.markdown("---")
    _historial(api, items)

    st.markdown("---")
    st.caption(
        "🎓 SOC Multiagente · Powered by langgraph-supervisor"
    )

    # Auto-refresh solo mientras haya análisis en curso.
    if (
        st.session_state.auto_refresh
        and online
        and st.session_state.processing_alerts
    ):
        time.sleep(5)
        st.session_state.last_refresh = datetime.now(UTC)
        st.rerun()


main()
