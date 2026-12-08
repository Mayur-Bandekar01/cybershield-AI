# CyberShield AI

**An autonomous mini Security Operations Center (SOC) for a small website and the machine it runs on.**
It watches live network traffic and login logs, detects attacks with machine learning, explains every verdict with SHAP,
and has a team of AI agents investigate each incident and write a PDF report.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-RandomForest%20%2B%20IsolationForest-F7931E?logo=scikitlearn&logoColor=white)
![SHAP](https://img.shields.io/badge/XAI-SHAP-8A2BE2)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![Gemini](https://img.shields.io/badge/LLM-Google%20Gemini-4285F4?logo=google&logoColor=white)
![Status](https://img.shields.io/badge/status-in%20development-yellow)

<!-- Add a screenshot or GIF of the dashboard here: it is the first thing a reviewer looks at.
![CyberShield dashboard](docs/dashboard.png) -->

## What it does

| Threat | How it is detected | What happens next |
|---|---|---|
| Network attacks (DoS, exploits, recon, backdoors…) | Live packet capture (Scapy) turned into flows, scored by a **RandomForest** trained on UNSW-NB15 | SHAP explains the top features behind the verdict; a kill-chain model predicts the attacker's next step |
| Zero-day / unknown traffic | **IsolationForest** anomaly score on the same features | Flagged as "Zero-Day Anomaly" even when the classifier sees nothing known |
| Website brute force | Every login attempt to the demo site is logged; N failures from one IP in a time window opens an alert | Desktop pop-up, dashboard alert, one-click block (HTTP 403) |
| SQL injection | A custom lexer-based detector (normalise → tokenise → analyse each quoting context → report SQL *structures*), not a regex blocklist | Severity Medium/High/Critical with reasons; evasion tricks (encoding, inline comments, `CHAR()`) raise severity |
| XSS | HTML/JS injection detector on the same inputs | Alert on the XSS page; the site always HTML-escapes, so nothing executes |
| RDP / SSH brute force | Windows/Linux auth logs read by the background daemon | Optional real OS firewall block with auto-unblock TTL |

## Highlights

- **Multi-agent investigation.** Seven agents share one incident: Log Monitoring → Threat Intelligence (AbuseIPDB, GeoIP)
  → Attack Pattern → Risk Assessment → **Lead Investigator** (Gemini, tool-calling) → Response → Report.
  The investigator cross-checks the others and may change severity by one level only with two independent signals.
  With no API key, a rule-based policy drives the same tools, so the pipeline never stalls.
- **Explainable AI.** Every ML decision ships with its SHAP top features, and every recommended action has a plain-English reason.
- **Predictive.** A Markov kill-chain model, seeded with a MITRE ATT&CK prior and updated from observed incidents,
  forecasts what an attacker is likely to do next.
- **Human in the loop.** Website responses are semi-automatic: agents recommend, the owner clicks to block.
  Local, private and well-known DNS IPs are protected from auto-blocking.
- **Safe by design.** The dashboard binds to `127.0.0.1` only; attacker-controlled strings reach PowerShell as environment
  variables, never as script text; SQL table names come from a fixed map, never input; passwords are never logged.
- **Educational SQLi / XSS labs.** A vulnerable query next to its parameterised version, in a read-only in-memory sandbox
  with an authoriser and a timeout, to show *why* the fix works.
- **Incident reports** exported as PDF and Markdown with MITRE mitigations.

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    NET["Live traffic<br/>(Scapy flows)"]
    LOGS["RDP / SSH logs"]
    SITE["Demo website<br/>target_site.py"]
  end
  subgraph Detection
    ML["RandomForest + IsolationForest<br/>+ SHAP"]
    SQLI["SQLi detector"]
    XSS["XSS detector"]
  end
  subgraph Agents
    TI["Threat Intel<br/>AbuseIPDB · GeoIP"]
    RISK["Risk + Kill-chain forecast"]
    LEAD["Lead Investigator<br/>(Gemini tool calls)"]
    RESP["Response + Report"]
  end
  DB[("SQLite<br/>shared incident store")]
  DASH["Streamlit SOC dashboard"]
  NET --> ML
  LOGS --> ML
  SITE --> SQLI & XSS
  ML & SQLI & XSS --> DB
  DB --> TI --> RISK --> LEAD --> RESP --> DB
  DB <--> DASH
```

`monitor_daemon.py` (network + logs), `target_site.py` (the website) and `app.py` (dashboard) are separate processes that
share one SQLite database, so each learns from the incidents the others record.

## Tech stack

Python · scikit-learn · SHAP · pandas / NumPy · Scapy · psutil · Streamlit · Plotly · Google Gemini (`google-genai`) ·
AbuseIPDB API · SQLite · fpdf2 · pytest

## Project structure

```
app.py                  Streamlit SOC dashboard (Security Overview, Brute Force, SQL Injection, XSS pages)
monitor_daemon.py       Background network + log monitor
target_site.py          Demo hosting-panel website that attackers can probe
train.py                Trains the ML bundle on UNSW-NB15
src/
  ml_engine.py          RandomForest + IsolationForest + SHAP
  agents.py, web_agents.py, investigator.py   Multi-agent pipeline and LLM Lead Investigator
  sqli_detector.py, xss_detector.py           Injection detectors
  sqli_lab.py, xss_lab.py                     Sandboxed teaching labs
  forecasting.py        Kill-chain Markov model (MITRE ATT&CK prior)
  threat_intel*.py      AbuseIPDB / GeoIP / reverse-DNS enrichment
  response_engine.py, auto_response.py        Blocking, rate limiting, safety checks
  explainable_ai.py     Plain-English reasons for every action
  report_generator.py   PDF / Markdown incident reports
tests/                  pytest suite (SQLi, XSS, web agents)
```

## Run it locally

Requires Python 3.11+. Live packet capture needs admin rights (and [Npcap](https://npcap.com) on Windows).

```bash
pip install -r requirements.txt pytest
cp .env.example .env          # all keys are optional
python train.py               # only if you want to retrain models/cybershield_bundle.joblib

streamlit run app.py          # dashboard  -> http://127.0.0.1:8501
python target_site.py         # demo website -> http://localhost:5000
python monitor_daemon.py      # optional: live network + log monitoring
```

Then attack the demo site from another tab: a few wrong passwords, `' OR 1=1 --` in the username, or
`<script>alert(1)</script>` in the search box, and watch the alerts and agent analysis appear on the dashboard.

### Tests

```bash
pytest tests/
```

## Configuration

Everything works without keys; they unlock extra signals.

| Variable | Default | Purpose |
|---|---|---|
| `GOOGLE_API_KEY` | none | Gemini for the Lead Investigator (falls back to rules) |
| `ABUSEIPDB_API_KEY` | none | IP reputation (free tier: 1,000 checks/day) |
| `ENFORCE_REAL_FIREWALL` | `false` | Actually add OS firewall rules instead of simulating them |
| `BLOCK_TTL_MINUTES` | `15` | Auto-unblock time |
| `WEB_BRUTE_FORCE_THRESHOLD` / `..._WINDOW_SECONDS` | `3` / `300` | Alert threshold for website logins |

See `.env.example` for the full list.

## Dataset

The models are trained on **UNSW-NB15** (UNSW Canberra Cyber), a public network-intrusion dataset with nine attack
categories. The repo ships a small sample; download the full training/testing CSVs from the
[official page](https://research.unsw.edu.au/projects/unsw-nb15-dataset) and place them in `data/` before running `train.py`.

## Roadmap

- [ ] Dashboard login (today it is local-only on purpose because it can run firewall commands)
- [ ] Docker Compose for the three processes
- [ ] Publish model metrics (precision/recall per attack category) in this README
- [ ] Hosted demo with simulated traffic

## Disclaimer

Built for learning and defensive security. Only monitor networks and systems you own or are authorised to test.
