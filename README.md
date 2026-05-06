# Student SIEM Project

## Run the project

1. Create and activate a virtual environment.
2. Install dependencies with `pip install -r requirements.txt`.
3. Start the Flask app with `python main.py`.
4. Open `http://127.0.0.1:5000` in your browser.

## Project structure

- `main.py` - Flask app and REST APIs
- `collector.py` - log and metric collection
- `detector.py` - threat detection rules
- `alert_engine.py` - alert generation and duplicate suppression
- `storage.py` - JSON storage for logs, alerts, and metrics
- `logs.txt` - sample application logs
- `templates/index.html` - dashboard UI
- `static/script.js` - frontend logic and auto-refresh
- `static/style.css` - dashboard styling
- `data/` - generated JSON storage files
