"""Búsqueda web con Tavily para contexto de amenazas."""

from __future__ import annotations

from langchain_tavily import TavilySearch

from config import config

_TAVILY_API_KEY = config.TAVILY_API_KEY
if not _TAVILY_API_KEY:
    raise ValueError("Falta TAVILY_API_KEY. Revisa tu fichero .env.")

# max_results=3 para no inflar el contexto que recibe el supervisor.
search_tool = TavilySearch(
    max_results=3,
    tavily_api_key=_TAVILY_API_KEY,
)
