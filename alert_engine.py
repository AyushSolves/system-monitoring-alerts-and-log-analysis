from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List


class AlertEngine:
    def __init__(self, duplicate_window_seconds: int = 30) -> None:
        self.duplicate_window_seconds = duplicate_window_seconds

    def build_alerts(
        self,
        detections: List[Dict[str, str]],
        recent_alerts: List[Dict[str, str]],
    ) -> List[Dict[str, str]]:
        alerts: List[Dict[str, str]] = []
        now = datetime.now(timezone.utc)

        for detection in detections:
            message = detection["message"]
            severity = detection["severity"]
            if self._is_duplicate(message, severity, recent_alerts, now):
                continue
            alerts.append(
                {
                    "timestamp": now.isoformat(),
                    "severity": severity,
                    "message": message,
                }
            )
        return alerts

    def _is_duplicate(
        self,
        message: str,
        severity: str,
        recent_alerts: List[Dict[str, str]],
        now: datetime,
    ) -> bool:
        for alert in recent_alerts[-20:]:
            if alert.get("message") != message or alert.get("severity") != severity:
                continue

            try:
                alert_time = datetime.fromisoformat(alert["timestamp"])
            except (KeyError, ValueError):
                continue

            if (now - alert_time).total_seconds() <= self.duplicate_window_seconds:
                return True
        return False
