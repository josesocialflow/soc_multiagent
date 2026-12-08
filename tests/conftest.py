"""Configuración mínima para que los tests no dependan del .env real."""

from __future__ import annotations

import os

# Las tools validan estas claves al importarse. En tests no se llaman APIs
# reales, así que basta con valores ficticios para permitir la importación.
for _clave in (
    "OPENAI_API_KEY",
    "TAVILY_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
    "METADEFENDER_API_KEY",
):
    os.environ.setdefault(_clave, "test-key")
