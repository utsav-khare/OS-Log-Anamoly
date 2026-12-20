import uvicorn
from fastapi import FastAPI
from database import init_alerts_table, fetch_logs, save_anomalies, fetch_anomalies
from detector import run_all_detections

HOST = "localhost"
PORT = 8000

app = FastAPI(title="OS Log Anomaly Detection Engine")
init_alerts_table()


@app.get("/")
def health_check():
    return {"status": "running", "url": f"http://{HOST}:{PORT}"}


@app.post("/analyze")
def analyze_logs(limit: int = 1000):
    df = fetch_logs(limit=limit)
    if df.empty:
        return {"message": "No logs found", "anomalies_detected": 0, "alerts": []}

    alerts = run_all_detections(df)
    save_anomalies(alerts)
    return {
        "logs_analyzed": len(df),
        "anomalies_detected": len(alerts),
        "alerts": alerts,
    }


@app.get("/alerts")
def get_alerts(limit: int = 50):
    return {"alerts": fetch_anomalies(limit=limit)}


if __name__ == "__main__":
    uvicorn.run("main:app", host=HOST, port=PORT, reload=True)