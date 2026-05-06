from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Deque, Dict, List


class ThreatDetector:
    def __init__(self) -> None:
        self.failed_login_timestamps: Deque[datetime] = deque()
        self.last_memory_percent: float | None = None

    def analyze(
        self,
        logs: List[Dict[str, str]],
        metrics: Dict[str, float],
        settings: Dict[str, float],
    ) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        findings.extend(self._detect_failed_logins(logs, settings))
        findings.extend(self._detect_error_keywords(logs))
        findings.extend(self._detect_cpu(metrics, settings))
        findings.extend(self._detect_memory(metrics, settings))
        return findings

    def _detect_failed_logins(self, logs: List[Dict[str, str]], settings: Dict[str, float]) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        now = datetime.now(timezone.utc)
        threshold = int(settings.get("failed_login_threshold", 3))
        window_seconds = int(settings.get("failed_login_window_seconds", 300))

        for log in logs:
            message = log.get("message", "").lower()
            if "failed login" in message or "login failed" in message:
                self.failed_login_timestamps.append(now)

        while self.failed_login_timestamps and (now - self.failed_login_timestamps[0]).total_seconds() > window_seconds:
            self.failed_login_timestamps.popleft()

        if len(self.failed_login_timestamps) >= threshold:
            findings.append(
                {
                    "severity": "HIGH",
                    "message": f"Multiple failed login attempts detected ({len(self.failed_login_timestamps)} within the last {window_seconds} seconds).",
                }
            )
        return findings

    def _detect_error_keywords(self, logs: List[Dict[str, str]]) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        keywords = {
            "error": "MEDIUM",
            "exception": "MEDIUM",
            "denied": "HIGH",
            "unauthorized": "HIGH",
            "warning": "LOW",
        }

        for log in logs:
            message = log.get("message", "").lower()
            for keyword, severity in keywords.items():
                if keyword in message:
                    findings.append(
                        {
                            "severity": severity,
                            "message": f"Keyword '{keyword}' found in application log: {log.get('message', '')}",
                        }
                    )
                    break
        return findings

    def _detect_cpu(self, metrics: Dict[str, float], settings: Dict[str, float]) -> List[Dict[str, str]]:
        cpu_percent = metrics.get("cpu_percent", 0.0)
        medium_threshold = float(settings.get("cpu_medium_threshold", 60))
        high_threshold = float(settings.get("cpu_high_threshold", 80))

        if cpu_percent >= high_threshold:
            return [{"severity": "HIGH", "message": f"High CPU usage detected at {cpu_percent}%."}]
        if cpu_percent >= medium_threshold:
            return [{"severity": "MEDIUM", "message": f"CPU usage crossed the warning threshold at {cpu_percent}%."}]
        return []

    def _detect_memory(self, metrics: Dict[str, float], settings: Dict[str, float]) -> List[Dict[str, str]]:
        memory_percent = metrics.get("memory_percent", 0.0)
        medium_threshold = float(settings.get("memory_medium_threshold", 70))
        high_threshold = float(settings.get("memory_high_threshold", 85))
        spike_delta = float(settings.get("memory_spike_delta", 15))
        findings: List[Dict[str, str]] = []

        if self.last_memory_percent is not None and memory_percent - self.last_memory_percent >= spike_delta:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "message": f"Memory spike detected. Usage changed from {self.last_memory_percent}% to {memory_percent}%.",
                }
            )

        if memory_percent >= high_threshold:
            findings.append(
                {
                    "severity": "HIGH",
                    "message": f"Memory usage is critically high at {memory_percent}%.",
                }
            )
        elif memory_percent >= medium_threshold:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "message": f"Memory usage crossed the warning threshold at {memory_percent}%.",
                }
            )

        self.last_memory_percent = memory_percent
        return findings
