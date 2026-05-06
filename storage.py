from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List


DEFAULT_SETTINGS = {
    "cpu_medium_threshold": 60,
    "cpu_high_threshold": 80,
    "memory_medium_threshold": 70,
    "memory_high_threshold": 85,
    "memory_spike_delta": 15,
    "failed_login_threshold": 3,
    "failed_login_window_seconds": 300,
    "collector_interval_seconds": 2,
}


class SQLiteStorage:
    def __init__(self, data_dir: str = "data", db_name: str = "siem.sqlite3") -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(exist_ok=True)
        self.db_path = self.data_dir / db_name
        self.legacy_logs_file = self.data_dir / "logs.json"
        self.legacy_alerts_file = self.data_dir / "alerts.json"
        self.legacy_metrics_file = self.data_dir / "metrics.json"
        self.legacy_settings_file = self.data_dir / "settings.json"
        self._initialize()

    def save_logs(self, logs: List[Dict[str, str]]) -> None:
        if not logs:
            return

        with self._connect() as connection:
            connection.executemany(
                """
                INSERT INTO logs (timestamp, source, type, message)
                VALUES (?, ?, ?, ?)
                """,
                [(log["timestamp"], log["source"], log["type"], log["message"]) for log in logs],
            )

    def save_alerts(self, alerts: List[Dict[str, str]]) -> None:
        if not alerts:
            return

        with self._connect() as connection:
            connection.executemany(
                """
                INSERT INTO alerts (timestamp, severity, message, status)
                VALUES (?, ?, ?, ?)
                """,
                [(alert["timestamp"], alert["severity"], alert["message"], "OPEN") for alert in alerts],
            )

    def save_metrics(self, metrics: Dict[str, float]) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO metrics (timestamp, cpu_percent, memory_percent)
                VALUES (?, ?, ?)
                """,
                (metrics["timestamp"], metrics["cpu_percent"], metrics["memory_percent"]),
            )

    def load_logs(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT timestamp, source, type, message
                FROM logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def load_alerts(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT timestamp, severity, message, status
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def load_metrics(self, limit: int = 120) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT timestamp, cpu_percent, memory_percent
                FROM metrics
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def load_latest_metrics(self) -> Dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT timestamp, cpu_percent, memory_percent
                FROM metrics
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()
        return dict(row) if row else {}

    def load_settings(self) -> Dict[str, float]:
        with self._connect() as connection:
            rows = connection.execute("SELECT key, value FROM settings").fetchall()

        settings = DEFAULT_SETTINGS.copy()
        for row in rows:
            key = row["key"]
            if key not in settings:
                continue
            settings[key] = self._coerce_setting(key, row["value"])
        return settings

    def update_settings(self, updates: Dict[str, float]) -> Dict[str, float]:
        current = self.load_settings()
        for key, value in updates.items():
            if key not in DEFAULT_SETTINGS:
                continue
            try:
                current[key] = self._coerce_setting(key, value)
            except (TypeError, ValueError):
                continue

        with self._connect() as connection:
            connection.executemany(
                """
                INSERT INTO settings (key, value)
                VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                [(key, str(value)) for key, value in current.items()],
            )
        return current

    def get_top_sources(self, limit: int = 5) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT source, COUNT(*) AS count
                FROM logs
                GROUP BY source
                ORDER BY count DESC, source ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_alert_summary(self) -> Dict[str, int]:
        summary = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT severity, COUNT(*) AS count
                FROM alerts
                GROUP BY severity
                """
            ).fetchall()
        for row in rows:
            severity = row["severity"].upper()
            if severity in summary:
                summary[severity] = row["count"]
        return summary

    def get_snapshot(self) -> Dict[str, Any]:
        metrics_history = list(reversed(self.load_metrics(limit=24)))
        recent_logs = self.load_logs(limit=20)
        recent_alerts = self.load_alerts(limit=20)
        current_metrics = metrics_history[-1] if metrics_history else {}

        return {
            "current_metrics": current_metrics,
            "metrics_history": metrics_history,
            "recent_logs": list(reversed(recent_logs)),
            "recent_alerts": list(reversed(recent_alerts)),
            "alert_summary": self.get_alert_summary(),
            "top_sources": self.get_top_sources(),
        }

    def _initialize(self) -> None:
        try:
            with self._connect() as connection:
                self._create_schema(connection)
                self._seed_default_settings(connection)
                self._migrate_legacy_json_if_needed(connection)
        except sqlite3.OperationalError:
            self._reset_database_files()
            with self._connect() as connection:
                self._create_schema(connection)
                self._seed_default_settings(connection)
                self._migrate_legacy_json_if_needed(connection)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _coerce_setting(self, key: str, value: Any) -> float | int:
        if key in {"failed_login_threshold", "failed_login_window_seconds", "collector_interval_seconds"}:
            return int(float(value))
        return float(value)

    def _create_schema(self, connection: sqlite3.Connection) -> None:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                type TEXT NOT NULL,
                message TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN'
            );

            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                cpu_percent REAL NOT NULL,
                memory_percent REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )

    def _seed_default_settings(self, connection: sqlite3.Connection) -> None:
        for key, value in DEFAULT_SETTINGS.items():
            connection.execute(
                """
                INSERT INTO settings (key, value)
                VALUES (?, ?)
                ON CONFLICT(key) DO NOTHING
                """,
                (key, str(value)),
            )

    def _migrate_legacy_json_if_needed(self, connection: sqlite3.Connection) -> None:
        if self._table_has_rows(connection, "logs"):
            return

        logs = self._read_legacy_json(self.legacy_logs_file, [])
        alerts = self._read_legacy_json(self.legacy_alerts_file, [])
        metrics = self._read_legacy_json(self.legacy_metrics_file, [])
        settings = self._read_legacy_json(self.legacy_settings_file, DEFAULT_SETTINGS.copy())

        if logs:
            connection.executemany(
                """
                INSERT INTO logs (timestamp, source, type, message)
                VALUES (?, ?, ?, ?)
                """,
                [(item["timestamp"], item["source"], item["type"], item["message"]) for item in logs],
            )

        if alerts:
            connection.executemany(
                """
                INSERT INTO alerts (timestamp, severity, message, status)
                VALUES (?, ?, ?, ?)
                """,
                [
                    (
                        item["timestamp"],
                        item["severity"],
                        item["message"],
                        item.get("status", "OPEN"),
                    )
                    for item in alerts
                ],
            )

        if metrics:
            connection.executemany(
                """
                INSERT INTO metrics (timestamp, cpu_percent, memory_percent)
                VALUES (?, ?, ?)
                """,
                [(item["timestamp"], item["cpu_percent"], item["memory_percent"]) for item in metrics],
            )

        if isinstance(settings, dict):
            connection.executemany(
                """
                INSERT INTO settings (key, value)
                VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                [(key, str(value)) for key, value in settings.items() if key in DEFAULT_SETTINGS],
            )

    def _table_has_rows(self, connection: sqlite3.Connection, table_name: str) -> bool:
        row = connection.execute(f"SELECT 1 FROM {table_name} LIMIT 1").fetchone()
        return row is not None

    def _read_legacy_json(self, path: Path, default: Any) -> Any:
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return default

    def _reset_database_files(self) -> None:
        for path in (self.db_path, self.db_path.with_name(f"{self.db_path.name}-journal")):
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass
