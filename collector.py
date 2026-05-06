from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import psutil


class LogCollector:
    def __init__(self, log_file: str = "logs.txt") -> None:
        self.log_file = Path(log_file)
        self._file_position = 0

    def collect_file_logs(self) -> List[Dict[str, str]]:
        if not self.log_file.exists():
            return []

        logs: List[Dict[str, str]] = []
        with self.log_file.open("r", encoding="utf-8") as handle:
            handle.seek(self._file_position)
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                logs.append(self._normalize_file_log(line))
            self._file_position = handle.tell()
        return logs

    def collect_system_metrics(self) -> Tuple[List[Dict[str, str]], Dict[str, float]]:
        cpu_percent = psutil.cpu_percent(interval=0.2)
        memory = psutil.virtual_memory()
        timestamp = datetime.now(timezone.utc).isoformat()

        metrics = {
            "timestamp": timestamp,
            "cpu_percent": round(cpu_percent, 2),
            "memory_percent": round(memory.percent, 2),
        }

        metric_logs = [
            {
                "timestamp": timestamp,
                "source": "system",
                "type": "metric",
                "message": f"CPU usage is {metrics['cpu_percent']}%",
            },
            {
                "timestamp": timestamp,
                "source": "system",
                "type": "metric",
                "message": f"Memory usage is {metrics['memory_percent']}%",
            },
        ]
        return metric_logs, metrics

    def _normalize_file_log(self, line: str) -> Dict[str, str]:
        timestamp = datetime.now(timezone.utc).isoformat()
        source = "application"
        log_type = "info"
        message = line

        if " - " in line:
            parts = line.split(" - ", 2)
            if len(parts) == 3:
                timestamp, level, message = parts
                log_type = level.strip().lower()

        return {
            "timestamp": timestamp,
            "source": source,
            "type": log_type,
            "message": message,
        }
