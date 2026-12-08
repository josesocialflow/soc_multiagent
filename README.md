<div align="center">

# 🛡️ SOC Multiagente

**Centro de seguridad con un supervisor y tres agentes de IA que filtran, analizan y notifican alertas.**

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-REST-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![LangChain](https://img.shields.io/badge/LangChain-agents-1C3C3C?style=for-the-badge)](https://www.langchain.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-supervisor-FF6F61?style=for-the-badge)](https://langchain-ai.github.io/langgraph/)
[![OpenAI](https://img.shields.io/badge/OpenAI-gpt--4o--mini-412991?style=for-the-badge&logo=openai&logoColor=white)](https://openai.com/)
[![Streamlit](https://img.shields.io/badge/Streamlit-dashboard-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![SQLite](https://img.shields.io/badge/SQLite-WAL-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Tests](https://img.shields.io/badge/Tests-18%20passed-2ea44f?style=for-the-badge&logo=pytest&logoColor=white)](#-tests)
[![Schema](https://img.shields.io/badge/Schema-v1.0-6f42c1?style=for-the-badge)](#-resultado-json)

</div>

---

> ⚠️ **Proyecto de laboratorio / portfolio.** Las alertas son simuladas y se introducen manualmente. El flujo puede enviar emails y mensajes de Telegram reales: usa un correo y un chat de pruebas durante el desarrollo.

## ✨ Características

| Característica | Descripción |
| --- | --- |
| **Supervisor + 3 agentes** | Triaje, análisis de amenaza y comunicación coordinados con LangGraph. |
| **Filtrado de falsos positivos** | El filtrador enriquece cada IOC y decide entre verdadero positivo, falso positivo o revisión manual. |
| **Threat intelligence** | VirusTotal, AbuseIPDB, MetaDefender, reputación web heurística y búsquedas con Tavily. |
| **Clasificación determinista** | Los umbrales de VirusTotal y el veredicto combinado se calculan en código, no con criterio del LLM. |
| **Notificación multicanal** | Email HTML con asunto determinista y Telegram con plantilla fija, fecha e ID del incidente. |
| **JSON versionado** | Resultado estable (`schema_version`) listo para FastAPI, Streamlit u otra aplicación. |
| **Seguro ante concurrencia** | SQLite WAL, reclamación atómica de incidentes, idempotencia por ID y sin estado global mutable. |
| **Dashboard opcional** | Streamlit consume la API REST; no ejecuta el supervisor directamente. |
| **Tests sin red** | 18 tests con mocks: parser, plantillas, SQLite concurrente y endpoints. |

## 🧠 Arquitectura

```mermaid
flowchart TD
    A[Cliente HTTP o Streamlit] -->|POST /v1/incidents| B[FastAPI]
    B --> C[(SQLite: en_cola)]
    B -->|202 + incident_id| A
    C --> D[BackgroundTask]
    D --> E[Supervisor LangGraph]
    E --> F[Filtrador]
    F -->|VERDADERO_POSITIVO| G[Analista]
    F -->|FALSO_POSITIVO / REVISION_MANUAL| H[Comunicador]
    G --> H
    H --> I[Gmail y Telegram]
    D --> J[Service: IncidentResult]
    J --> C
    A -->|GET /v1/incidents/id| B
```

### 🤖 Los agentes

| Agente | Responsabilidad | Herramientas principales |
| --- | --- | --- |
| 🔎 `filtrador` | Triaje: decide si la alerta es real | `extraer_iocs`, `validar_ioc`, `enriquecer_ioc` |
| 🧠 `analista` | Severidad, impacto, TTPs y mitigaciones | `search_tool`, `evaluar_reputacion_web` |
| 📣 `comunicador` | Envía y confirma las notificaciones | `enviar_email_alerta`, `enviar_telegram_alerta` |

> 💡 **Decisión de diseño:** el LLM no decide si un IOC es malicioso. VirusTotal aplica umbrales fijos:
> `malicious > 5` → **MALICIOSO**, `malicious > 0` o `suspicious > 3` → **SOSPECHOSO**, resto → **LIMPIO**.

## 🧰 Stack

| Capa | Tecnología |
| --- | --- |
| 🧠 Agentes | LangChain + LangGraph + `langgraph-supervisor` |
| 🤖 Modelo | OpenAI `gpt-4o-mini` con temperatura `0.1` |
| 🌐 API | FastAPI + Uvicorn |
| 💾 Persistencia | SQLite (WAL) |
| 🎨 Dashboard | Streamlit |
| 🧪 Tests | Pytest + `TestClient` + mocks |
| 🔍 Threat intel | VirusTotal, AbuseIPDB, MetaDefender, Tavily |

## 📂 Estructura

```text
soc_multiagent/
├── app.py              # 🚀 API FastAPI
├── service.py          # 🧩 Supervisor -> IncidentResult (JSON)
├── storage.py          # 💾 SQLite: persistencia e idempotencia
├── soc_schemas.py      # 📦 Modelos Pydantic versionados
├── dashboard.py        # 🎨 Dashboard Streamlit (consume la API)
├── supervisor.py       # 🧠 Supervisor LangGraph
├── agents.py           # 🤖 Definición de los tres agentes
├── ids.py              # 🆔 Generación de IDs SOC-...
├── fechas.py           # 📅 Fechas deterministas y parsing del ID
├── normalizacion.py    # 🔤 Alias de severidad/veredicto/riesgo
├── ejemplos_alertas.txt # 📝 Ejemplos para el formulario del dashboard
├── ruff.toml            # 🧹 Configuración de Ruff (raíz del repo)
├── pyrightconfig.json   # 🧠 Configuración de basedpyright/Pyright
├── tools/              # 🧰 Threat intelligence y notificaciones
└── tests/              # 🧪 Tests sin llamadas a APIs reales
```

## 🚀 Puesta en marcha

### 1. Dependencias

```bash
pip install -r requirements.txt
```

### 2. Variables de entorno

Copia `.env.example` a `.env` y rellena las claves:

```bash
cp .env.example .env
```

| Variable | Uso |
| --- | --- |
| `OPENAI_API_KEY` | Modelo de los agentes |
| `TAVILY_API_KEY` | Búsquedas web de contexto |
| `VIRUSTOTAL_API_KEY` | Análisis de IOCs |
| `ABUSEIPDB_API_KEY` | Reputación de IPs |
| `METADEFENDER_API_KEY` | Análisis multmotor |
| `GOOGLE_CREDENTIALS_FILE` / `GMAIL_TOKEN_FILE` | OAuth de Gmail |
| `SOC_EMAIL_RECIPIENT` / `SOC_EMAIL_SENDER` | Destino y remitente |
| `AGENTE_TELEGRAM_TOKEN` / `AGENTE_TELEGRAM_CHAT_ID` | Bot y chat de Telegram |
| `SOC_DB_PATH` | Ruta de SQLite (por defecto `incidents.db`) |
| `SOC_API_URL` | URL que usa el dashboard |

### 3. Ejecuta siempre desde este directorio

```bash
cd Tema06/soc_multiagent
```

Así se carga el `.env` y resuelven los imports planos (`from config import config`, `from tools import ...`).

## 🖥️ Uso

### Terminal

```bash
python probar_alerta.py
```

### API REST

```bash
uvicorn app:app --reload --port 8000
```

Documentación interactiva: **http://localhost:8000/docs**

```bash
curl -X POST http://localhost:8000/v1/incidents \
  -H "Content-Type: application/json" \
  -d '{
    "alerta": "Alerta EDR: conexión desde 185.220.101.1 a hxxp://evil[.]com/payload con hash d41d8cd98f00b204e9800998ecf8427e"
  }'
```

Respuesta `202 Accepted`:

```json
{
  "incident_id": "SOC-20261207-181901-8bf01f49",
  "estado": "en_cola",
  "url": "/v1/incidents/SOC-20261207-181901-8bf01f49"
}
```

Consulta el estado:

```bash
curl http://localhost:8000/v1/incidents/SOC-20261207-181901-8bf01f49
```

### Dashboard

Con la API arrancada:

```bash
streamlit run dashboard.py
```

El dashboard consume la API REST (no ejecuta LangChain) y permite lanzar
alertas, monitorizar su estado, revisar IOCs/acciones/notificaciones y
descargar el JSON. La URL de la API se cambia en la barra lateral o con
`SOC_API_URL` (por defecto `http://localhost:8000`).

#### 📝 Campos del formulario

El formulario es estructurado y el dashboard compone con él el texto `alerta`
que envía a `POST /v1/incidents`.

| Campo | ¿Obligatorio? | Uso | Ejemplo |
| --- | :---: | --- | --- |
| **Tipo de amenaza** | Sí (predefinido) | Pista del escenario que se añade al texto | `Malware Detection` |
| **Severidad declarada** | Sí (predefinido) | Informativa: la severidad real la decide el analista | `High` |
| **Fuente / sensor** | No | Origen de la detección | `dashboard`, `EDR`, `IDS` |
| **IP origen** | Opcional* | IOC: IP de origen de la actividad | `185.220.101.1` |
| **IP destino** | Opcional | IOC: IP de destino del tráfico | `10.0.0.5` |
| **URL sospechosa** | Opcional* | IOC: dominio o URL implicada | `hxxp://evil[.]com/payload` |
| **Hash de archivo** | Opcional* | IOC: SHA256 / MD5 / SHA1 | `d41d8cd98f00b204e9800998ecf8427e` |
| **Descripción** | Opcional* | Contexto en texto libre para el triaje | `Conexión saliente repetida…` |
| **ID del incidente** | No | Idempotencia; si se omite, se genera `SOC-...` | `SOC-PRUEBA-001` |
| **Incluir debug** | No | Añade los mensajes del grafo al resultado | marcado / desmarcado |

\* Debes rellenar **al menos uno** de: IP origen, IP destino, URL, hash o
descripción. Si no, el dashboard no envía la alerta.

Por ejemplo, el formulario genera un texto como este y lo envía como `alerta`:

```text
Alerta de seguridad detectada:
- Tipo de amenaza: Malware Detection
- Severidad declarada: High
- Fuente: dashboard
- IP origen: 185.220.101.1
- URL sospechosa: hxxp://evil[.]com/payload
- Descripción: Conexión saliente repetida…
```

> 📝 En [`ejemplos_alertas.txt`](ejemplos_alertas.txt) tienes **4 alertas de
ejemplo** listas para copiar en el formulario: malware, phishing, port scan y
acceso no autorizado. Son datos ficticios (rangos RFC 5737, dominios
`.example` y hash EICAR), seguros de usar.

#### 🔄 Monitor y auto-refresh

- El **monitor** consulta `GET /v1/incidents/{id}` para cada análisis en curso y
  muestra su progreso y estado (`en_cola`, `en_proceso`, `completado`, `error`).
- El **auto-refresh** solo se activa mientras hay análisis en curso, para no
  refrescar la página mientras rellenas el formulario.
- El **historial** permite filtrar por estado, período, orden y número de
  incidentes, y cargar el detalle completo de cada uno.

## 🔌 Endpoints

| Método | Ruta | Descripción |
| :---: | --- | --- |
| `GET` | `/health` | ❤️ Comprobación de vida |
| `POST` | `/v1/incidents` | 📥 Acepta una alerta y responde `202` con el ID |
| `GET` | `/v1/incidents/{id}` | 🔎 Estado y JSON del incidente |
| `GET` | `/v1/incidents?limit=20&offset=0` | 📋 Listado paginado |

### 🔁 Idempotencia y conflictos

- ♻️ Mismo `incident_id` + misma alerta → `200` con el resultado existente, **sin reanalizar**.
- 🚫 Mismo `incident_id` + otra alerta → `409 Conflict`.
- 🆔 Si no envías `incident_id`, la API genera `SOC-YYYYMMDD-HHMMSS-XXXXXXXX`.

## 📦 Resultado JSON

<details>
<summary><strong>Ver ejemplo completo de <code>IncidentResult</code></strong></summary>

```json
{
  "schema_version": "1.0",
  "incident_id": "SOC-20261207-181901-8bf01f49",
  "estado": "completado",
  "alerta": "Alerta EDR: conexión desde 185.220.101.1 ...",
  "fecha_alerta": "07/12/2026 18:19 UTC",
  "fecha_iso": "2026-12-07T18:19:01+00:00",
  "thread_id": "SOC-20261207-181901-8bf01f49",
  "duracion_ms": 18432,
  "triaje": {
    "veredicto": "VERDADERO_POSITIVO",
    "confianza": "ALTA",
    "resumen": "Conexión desde una IP maliciosa hacia un dominio sospechoso.",
    "iocs": [
      {
        "valor": "185.220.101.1",
        "tipo": "IP",
        "veredicto": "MALICIOSO"
      }
    ],
    "evidencia": ["VirusTotal: 12/70 detecciones para la IP"],
    "justificacion": "La IP está confirmada como maliciosa.",
    "recomendacion": "Analizar la amenaza."
  },
  "analisis": {
    "tipo_amenaza": "Malware",
    "ttps": ["T1071 Application Layer Protocol"],
    "severidad": "ALTA",
    "justificacion_severidad": "C2 confirmado y descarga de payload.",
    "impacto_potencial": "Endpoint comprometido.",
    "acciones_inmediatas": [
      "Bloquear la IP en el firewall",
      "Aislar el endpoint afectado"
    ],
    "plan_corto_plazo": ["Revisar los logs DNS"],
    "plan_largo_plazo": ["Segmentar la red"],
    "timeline": ["0-2h bloqueo y aislamiento"],
    "riesgo": "ALTO",
    "vectores_propagacion": "Movimiento lateral por SMB"
  },
  "notificaciones": [
    {
      "canal": "email",
      "estado": "enviado",
      "destino": "soc@example.com",
      "detalle": "⚠️ ALTO - Malware - SOC-... - Respuesta en 2h",
      "message_ids": ["abc123"]
    },
    {
      "canal": "telegram",
      "estado": "enviado",
      "destino": "8802909984",
      "detalle": "texto plano",
      "message_ids": ["39"]
    }
  ],
  "resumen_supervisor": "📌 SUPERVISIÓN COMPLETADA ...",
  "errores": [],
  "advertencias": [],
  "debug": null
}
```

</details>

`debug` solo se rellena si envías `"incluir_debug": true`. Contiene los mensajes completos del grafo y puede ser voluminoso.

## 📨 Ejemplo de notificación

**Telegram**

```text
🚨 Alerta de conexión maliciosa

• IP: 185.220.101.1 (MALICIOSO)
• Dominio: evil.com (SOSPECHOSO)
• URL: http://evil.com/payload (PARCIAL)

⚠️ Acciones recomendadas:
• Bloquear la IP en el firewall
• Monitorear tráfico hacia evil.com

🔍 Riesgo: ALTO

⏳ Respuesta en 2h

📅 Fecha de la alerta: 07/12/2026 18:19 UTC
🆔 ID del incidente: SOC-20261207-181901-8bf01f49
```

**Asunto del email**

```text
⚠️ ALTO - Malware - SOC-20261207-181901-8bf01f49 - Respuesta en 2h
```

## 🔒 Concurrencia e idempotencia

El diseño evita el estado global mutable, que era el principal riesgo al pasar de un script a una API concurrente:

- ✅ El ID y la fecha viajan en la alerta y se derivan del propio ID `SOC-YYYYMMDD-HHMMSS-...`. Las tools no leen variables globales.
- ✅ SQLite se abre por operación, con WAL y `busy_timeout`. `incident_id` es clave primaria.
- ✅ `INSERT OR IGNORE` + `UPDATE ... WHERE estado='en_cola'` garantizan que una alerta se procese una sola vez aunque lleguen peticiones duplicadas.
- ✅ Si una ejecución se queda atascada en `en_proceso`, otra puede reclamarla pasados 15 minutos.
- ✅ La cache TTL de threat intelligence y el envío de Gmail usan locks.

## 🧪 Tests

```bash
pytest -q
```

Los tests **no llaman** a OpenAI, VirusTotal, AbuseIPDB, MetaDefender, Gmail ni Telegram. Cubren:

- 🧩 Parsing de los informes de los agentes a `IncidentResult`.
- 📨 Plantillas exactas de email y Telegram, incluyendo fecha e ID.
- 💾 Persistencia SQLite y concurrencia: solo un creador/reclamo gana.
- 🌐 Endpoints FastAPI, idempotencia y conflictos.
- 🔀 Concurrencia del servicio sin mezclar IDs ni fechas.

## 🛡️ Seguridad y limitaciones

- 🔐 No subas `.env`, `credentials.json`, `token.json` ni `incidents.db` al repositorio; están en `.gitignore`.
- 🚧 La API no incluye autenticación por defecto. No la expongas a Internet sin reverse proxy, TLS, autenticación y rate limiting.
- 🧪 Las alertas son simuladas y se introducen manualmente; no hay ingesta automática desde EDR/SIEM.
- 📣 Los envíos son reales: usa un chat/correo de pruebas durante el desarrollo.
- 📝 Los informes de los agentes son texto libre. El parser es tolerante, pero si cambias los prompts conviene actualizar los tests de `tests/test_service.py`.

## 🗺️ Roadmap

- [x] 🧠 Supervisor multiagente con LangGraph
- [x] 🔎 Triaje determinista con threat intelligence
- [x] 📣 Notificaciones por email y Telegram
- [x] 📦 Resultado JSON versionado
- [x] 🚀 API FastAPI con idempotencia
- [x] 💾 Persistencia SQLite segura ante concurrencia
- [x] 🎨 Dashboard Streamlit
- [x] 🧪 Tests sin llamadas reales
- [ ] 🔐 Autenticación y rate limiting
- [ ] 🐳 Docker + CI/CD
- [ ] 📡 Ingesta automática desde EDR/SIEM
- [ ] 📊 Métricas y retención de incidentes

<div align="center">

---

📌 **Nota:** Este proyecto es una prueba de concepto. No es un producto terminado.

</div>
