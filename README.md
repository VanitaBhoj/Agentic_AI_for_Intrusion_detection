# Agentic AI Intrusion Detection & Response System

Academic prototype (CSE27-401). Hybrid detection on **CICIDS2017**, live replay across **all source IPs** in `10.0.0.0/16`, bounded investigation agents, and human-approved response.

## Dataset this project uses

Your files:

`C:\Users\Vanita Bhoj\Downloads\dataset\CICIDS2017 Dataset`

| File | Used? |
| --- | --- |
| `Multi-Class Classification\CICIDS2017.csv` (~2.67M rows, 4 flow features + 12 classes) | **Yes** — training and live replay |
| `Binary Classification\CICIDS2017.csv` (label + row index only) | **No** — it has no flow features |

The multi-class file has no IP columns. The live stream assigns every row a source IP so **all 65,536 addresses in 10.0.0.0/16** are monitored as the file is replayed.

## Run

```powershell
cd D:\Agentic-AI-IDS
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts/train_models.py
python -m uvicorn src.main:app --reload
```

Second terminal:

```powershell
cd D:\Agentic-AI-IDS\frontend
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) and click **Start live stream**.

That replays the full 2.67M-row file at ~80 flows/second (several hours). For a shorter demo:

- Dashboard still uses Start live stream, or
- API: `POST http://127.0.0.1:8000/stream/start` with `{"rate": 200, "limit": 20000}`

Stop with **Stop** or `POST /stream/stop`.

API docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

Incident reports are generated after investigation:

- `GET /reports/{incident_id}` returns the latest structured JSON report.
- `GET /reports/{incident_id}/download` downloads the Markdown report.

Reports are stored with existing agent-run data; an incident must have a completed investigation and reporting stage before either endpoint returns a report. An analyst approval records a demo-only simulation of the recommended response steps. It does not change firewall, host, or account systems.

## What is in this version

- CICIDS2017 reduced-feature training (Random Forest + XGBoost, best model served)
- Isolation Forest anomaly evidence
- Rules + risk score + incident grouping
- Live replay of **every row / every IP**
- WebSocket live alerts
- IP inventory page
- Investigation / ATT&CK / playbook agents
- Human approve/reject (no automatic blocking)
- Evaluation metrics in `reports/` after training

## Not included

- Original 80-feature CICFlowMeter CSVs or Zeek live capture
- PostgreSQL/pgvector and Redis (in-process stream + SQLite instead)
- Executing firewall blocks
