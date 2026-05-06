from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict

from alert_engine import AlertEngine
from collector import LogCollector
from detector import ThreatDetector
from storage import SQLiteStorage


class SIEMBackgroundService:
    def __init__(
        self,
        collector: LogCollector,
        detector: ThreatDetector,
        storage: SQLiteStorage,
        alert_engine: AlertEngine,
    ) -> None:
        self.collector = collector
        self.detector = detector
        self.storage = storage
        self.alert_engine = alert_engine
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return

        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="siem-collector", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def run_once(self) -> Dict[str, Any]:
        with self._lock:
            settings = self.storage.load_settings()
            file_logs = self.collector.collect_file_logs()
            metric_logs, metrics = self.collector.collect_system_metrics()
            normalized_logs = file_logs + metric_logs

            detections = self.detector.analyze(normalized_logs, metrics, settings)
            detection_logs = self._build_detection_logs(detections)
            recent_alerts = self.storage.load_alerts(limit=20)
            alerts = self.alert_engine.build_alerts(detections, recent_alerts)

            self.storage.save_logs(normalized_logs + detection_logs)
            self.storage.save_metrics(metrics)
            self.storage.save_alerts(alerts)

            return {
                "metrics": metrics,
                "new_logs": normalized_logs + detection_logs,
                "new_alerts": alerts,
            }

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            settings = self.storage.load_settings()
            interval_seconds = max(1, int(settings.get("collector_interval_seconds", 2)))
            self.run_once()
            self._stop_event.wait(interval_seconds)

    def _build_detection_logs(self, detections: list[dict[str, str]]) -> list[dict[str, str]]:
        timestamp = datetime.now(timezone.utc).isoformat()
        severity_to_type = {
            "LOW": "warning",
            "MEDIUM": "warning",
            "HIGH": "error",
        }

        logs: list[dict[str, str]] = []
        for detection in detections:
            severity = detection.get("severity", "LOW").upper()
            logs.append(
                {
                    "timestamp": timestamp,
                    "source": "system",
                    "type": severity_to_type.get(severity, "warning"),
                    "message": detection.get("message", ""),
                }
            )
        return logs
