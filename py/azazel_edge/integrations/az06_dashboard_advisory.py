"""Single-flight refresh of the optional legacy AZ-06 effectiveness advisory."""
from __future__ import annotations

import os
import threading
import time

from azazel_edge.deception_effectiveness_client import EffectivenessAdvisoryReader, KnowledgeAuthConfig


def unavailable(reason):
    return {"available": False, "reason": reason, "detail": None, "advisory": None}


class AdvisoryCache:
    def __init__(self):
        self.lock = threading.Lock()
        self.config = None
        self.worker = None
        self.expires = 0.0
        self.value = unavailable("unconfigured")

    def snapshot(self):
        url = os.environ.get("AZ_KNOWLEDGE_BASE_URL", "").strip()
        environment = (os.environ.get("AZAZEL_DECEPTION_ENVIRONMENT_ID", "").strip()
                       or os.environ.get("AZAZEL_NODE_ID", "").strip() or "edge-local")
        config = (url, environment, KnowledgeAuthConfig.from_env()) if url else None
        with self.lock:
            if config != self.config:
                self.config = config
                self.value = unavailable("pending" if config else "unconfigured")
                self.expires = 0
            if config and time.monotonic() >= self.expires:
                self.value = unavailable("pending")
                if self.worker is None:
                    self.worker = threading.Thread(target=self._refresh, args=(config,), daemon=True,
                                                   name="dashboard-az06-advisory")
                    try:
                        self.worker.start()
                    except RuntimeError:
                        self.worker = None
                        self.value = unavailable("error")
                        self.expires = time.monotonic() + 30
            return self.value.copy()

    def _refresh(self, config):
        url, environment, auth = config
        try:
            result = EffectivenessAdvisoryReader(url, auth=auth).get_advisory(environment)
            value = {"available": result.available, "reason": result.reason, "detail": None,
                     "advisory": result.advisory if result.available else None}
        except Exception:
            value = unavailable("error")
        with self.lock:
            if self.config == config:
                self.value = value
                self.expires = time.monotonic() + 30
            self.worker = None


effectiveness_cache = AdvisoryCache()
