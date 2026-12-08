"""Cache TTL en memoria compartida por las herramientas de threat intelligence."""

from __future__ import annotations

import threading
import time
from collections.abc import Hashable


class TTLCache:
    """Cache simple con caducidad y límite de entradas.

    Se usa para no agotar las cuotas gratuitas de VirusTotal, AbuseIPDB y
    MetaDefender cuando el supervisor reinyecta la misma alerta varias veces.

    Es segura para uso concurrente: la API puede procesar varios incidentes en
    paralelo y todos comparten esta cache.
    """

    def __init__(self, ttl_seconds: int, max_entries: int = 256) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._data: dict[Hashable, tuple[float, dict]] = {}
        self._lock = threading.Lock()

    def get(self, key: Hashable) -> dict | None:
        """Devuelve el valor si existe y sigue vigente."""
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None

            stored_at, value = entry
            if (time.monotonic() - stored_at) > self.ttl_seconds:
                self._data.pop(key, None)
                return None
            return value

    def set(self, key: Hashable, value: dict) -> None:
        """Guarda un valor, descartando la entrada más antigua si está llena."""
        with self._lock:
            if len(self._data) >= self.max_entries and key not in self._data:
                oldest_key = min(
                    self._data, key=lambda k: self._data[k][0]
                )
                self._data.pop(oldest_key, None)

            self._data[key] = (time.monotonic(), value)

    def clear(self) -> None:
        """Vacía la cache."""
        with self._lock:
            self._data.clear()
