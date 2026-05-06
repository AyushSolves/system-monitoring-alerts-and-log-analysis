from __future__ import annotations

import atexit
from functools import wraps
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

from alert_engine import AlertEngine
from background_service import SIEMBackgroundService
from collector import LogCollector
from detector import ThreatDetector
from storage import SQLiteStorage


BASE_DIR = Path(__file__).resolve().parent

app = Flask(__name__, template_folder=str(BASE_DIR / "templates"), static_folder=str(BASE_DIR / "static"))
app.secret_key = "student-siem-demo-secret-key"

collector = LogCollector(str(BASE_DIR / "logs.txt"))
detector = ThreatDetector()
storage = SQLiteStorage(str(BASE_DIR / "data"))
alert_engine = AlertEngine()
background_service = SIEMBackgroundService(collector, detector, storage, alert_engine)

USERS = {
    "admin": "admin123",
}


def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped_view


def api_login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if "user" not in session:
            return jsonify({"status": "error", "message": "Authentication required"}), 401
        return view_func(*args, **kwargs)

    return wrapped_view


def build_alert_summary(alerts):
    summary = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    for alert in alerts:
        severity = alert.get("severity", "").upper()
        if severity in summary:
            summary[severity] += 1
    return summary


@app.route("/")
def home():
    if "user" in session:
        return redirect(url_for("dashboard_page"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user" in session:
        return redirect(url_for("dashboard_page"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        if USERS.get(username) == password:
            session["user"] = username
            return redirect(url_for("dashboard_page"))
        error = "Invalid username or password. Try admin / admin123."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard_page():
    return render_template("dashboard.html", user=session["user"])


@app.route("/logs")
@login_required
def logs_page():
    return render_template("logs.html", user=session["user"])


@app.route("/alerts")
@login_required
def alerts_page():
    return render_template("alerts.html", user=session["user"])


@app.route("/analytics")
@login_required
def analytics_page():
    return render_template("analytics.html", user=session["user"])


@app.route("/settings")
@login_required
def settings_page():
    return render_template("settings.html", user=session["user"], settings=storage.load_settings())


@app.route("/about")
def about_page():
    return render_template("about.html", user=session.get("user"))


@app.route("/api/refresh")
@api_login_required
def refresh():
    snapshot = storage.get_snapshot()
    snapshot["status"] = "ok"
    return jsonify(snapshot)


@app.route("/api/logs")
@api_login_required
def get_logs():
    logs = list(reversed(storage.load_logs(limit=1000)))
    return jsonify({"status": "ok", "logs": logs})


@app.route("/api/alerts")
@api_login_required
def get_alerts():
    alerts = list(reversed(storage.load_alerts(limit=200)))
    return jsonify(
        {
            "status": "ok",
            "alerts": alerts,
            "summary": storage.get_alert_summary(),
        }
    )


@app.route("/api/analytics")
@api_login_required
def get_analytics():
    metrics_history = list(reversed(storage.load_metrics(limit=30)))
    alerts = list(reversed(storage.load_alerts(limit=200)))
    return jsonify(
        {
            "status": "ok",
            "metrics_history": metrics_history,
            "alert_summary": storage.get_alert_summary(),
            "alerts": alerts,
            "top_sources": storage.get_top_sources(),
        }
    )


@app.route("/api/settings", methods=["GET", "POST"])
@api_login_required
def settings_api():
    if request.method == "GET":
        return jsonify({"status": "ok", "settings": storage.load_settings()})

    payload = request.get_json(silent=True) or {}
    updated_settings = storage.update_settings(payload)
    return jsonify({"status": "ok", "settings": updated_settings})


def ensure_seed_data() -> None:
    if storage.load_latest_metrics():
        return
    background_service.run_once()


atexit.register(background_service.stop)


if __name__ == "__main__":
    ensure_seed_data()
    background_service.start()
    app.run(debug=True, use_reloader=False)
