import pandas as pd
import uvicorn
from fastapi import FastAPI, HTTPException

from database import (
    init_tables,
    has_new_logs,
    fetch_logs,
    mark_logs_processed,
    save_anomalies,
    get_alerts,
)
from detector import run_all_detections

app = FastAPI(title="OS Log Anomaly Detection Engine")
init_tables()


@app.get("/")
def health_check():
    return {"status": "running", "database": "Neon PostgreSQL"}


@app.post("/analyze")
def analyze_logs():
    try:
        if not has_new_logs():
            return {
                "status": "skipped",
                "message": "No new logs to analyze",
                "new_anomalies_saved": 0,
                "anomalies": [],
            }

        logs = fetch_logs(limit=500)
        if not logs:
            return {
                "status": "skipped",
                "message": "Logs table is empty",
                "new_anomalies_saved": 0,
                "anomalies": [],
            }

        df = pd.DataFrame(logs)
        anomalies = run_all_detections(df)
        saved_count = save_anomalies(anomalies)
        mark_logs_processed()

        return {
            "status": "success",
            "logs_analyzed": len(logs),
            "anomalies_detected": len(anomalies),
            "new_anomalies_saved": saved_count,
            "anomalies": anomalies,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/alerts")
def fetch_alerts(limit: int = 100):
    try:
        alerts = get_alerts(limit=limit)
        return {"count": len(alerts), "alerts": alerts}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    print("Swagger Docs: http://127.0.0.1:8000/docs")
    uvicorn.run(app, host="127.0.0.1", port=8000)