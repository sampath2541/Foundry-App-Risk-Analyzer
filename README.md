# Enterprise Entra ID Application Risk Analyzer Agent

An end-to-end, passwordless enterprise AI agent built on **Azure AI Foundry**, **Azure Functions (Python 3.12)**, **Azure SQL Database**, **Azure Service Bus**, **Azure AI Search (RAG)**, and **Azure Logic Apps** to continuously detect, score, audit, and alert on Microsoft Entra ID application security risks against NIST controls.

---

## Architecture Overview

```text
User / Security Analyst
        │
        ▼
Azure AI Foundry Agent (GPT-4o)
  ├── RAG: Azure AI Search (NIST Security Controls)
  ├── Tool 1: POST /api/GetApplicationRisk   (Live Microsoft Graph scan)
  └── Tool 2: POST /api/GetRiskHistory       (Historical Azure SQL queries)
        │
        ▼
Azure Function App: foundry-app-risk-api-2026 (Python 3.12, UK South)
  ├── Auth: System-Assigned Managed Identity (Zero static secrets)
  ├── Live Graph API Scan (Application.Read.All, Directory.Read.All)
  ├── Azure Table Storage (foundrydlproject)
  ├── Azure SQL Serverless (GovernanceRiskDB @ foundry-risk-sql-2026)
  │     └── Automatic retry on HYT00 cold-start auto-pause timeouts
  ├── Async Queue: POST /api/QueueTenantScan → 202 Accepted
  │     └── Azure Service Bus Standard (foundry-risk-sb-2026 / risk-scan-jobs)
  │           └── Trigger: ProcessRiskScan (MaxDeliveryCount=5 → DLQ)
  └── Webhook Alert: Azure Logic App (foundry-risk-alert-logic-2026)
        └── Automated email alerts for CRITICAL / HIGH findings
```

---

## Key Features

- **Zero-Secret / Passwordless Security:** Uses Microsoft Entra ID **System-Assigned Managed Identity** across Microsoft Graph, Azure Table Storage, Azure SQL Database, and Azure Service Bus (`ServiceBusConnection__fullyQualifiedNamespace`).
- **Synchronous & Asynchronous Execution:**
  - `GetApplicationRisk`: Live Entra ID scan returning structured risk scores, findings, and explicit `NOT_FOUND` contracts (preventing LLM hallucinations).
  - `GetRiskHistory`: Queries `GovernanceRiskDB` (`Applications`, `RiskScans`, `ScanFindings`) to track historical risk drift.
  - `QueueTenantScan` + `ProcessRiskScan`: Decoupled **Service Bus** background pipeline returning `202 Accepted` with automatic retries and **Dead-Letter Queue (DLQ)** resilience.
- **Automated Alerting:** Triggers an **Azure Logic App (Consumption)** webhook to email findings whenever `CRITICAL` or `HIGH` risks are detected.
- **AI Quality & Safety Governance:** Evaluated via Azure AI Foundry using `eval_dataset.jsonl` (covering groundedness, tool routing accuracy, `NOT_FOUND` edge cases, and prompt-injection resistance).
- **Bulletproof CI/CD:** GitHub Actions bundles Linux x64 Python 3.12 dependencies into `.python_packages/lib/site-packages` and deploys directly with `respect-funcignore: true` and `remote-build: false`.

---

## Azure Resources

| Service | Resource Name | Purpose |
| :--- | :--- | :--- |
| **Azure Function App** | `foundry-app-risk-api-2026` | Python 3.12 serverless API & queue worker (`uksouth`) |
| **Azure SQL Database** | `GovernanceRiskDB` (`foundry-risk-sql-2026`) | Serverless relational audit store |
| **Azure Service Bus** | `foundry-risk-sb-2026` (`risk-scan-jobs`) | Standard tier async job queue + DLQ |
| **Azure Table Storage** | `foundrydlproject` | Lightweight scan log store |
| **Azure Logic App** | `foundry-risk-alert-logic-2026` | Consumption webhook for `CRITICAL`/`HIGH` email alerts |
| **Azure AI Foundry** | Project & Agent | Orchestration, OpenAPI 3.0 tools, & automated evaluations |
| **Azure AI Search** | NIST Controls Index | Grounded RAG policy citations |
| **Application Insights** | Connected to Function App | Logs, KQL exception tracing, and alert rules |

---

## API Endpoints

| Route | Method | Trigger | Description |
| :--- | :--- | :--- | :--- |
| `/api/GetApplicationRisk` | `POST` | HTTP | Live Microsoft Graph scan; writes to Table Storage & SQL |
| `/api/GetRiskHistory` | `POST` | HTTP | Queries historical scan records from `GovernanceRiskDB` |
| `/api/QueueTenantScan` | `POST` | HTTP | Enqueues async scan job to Service Bus (`202 Accepted`) |
| *(Background)* | Queue | Service Bus | `ProcessRiskScan` executes scan, writes SQL, & sends Logic App alerts |

### Example Request (`GetRiskHistory`)

```bash
curl -X POST "https://foundry-app-risk-api-2026.azurewebsites.net/api/GetRiskHistory" \
  -H "x-functions-key: <FUNCTION_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"appName": "", "limit": 5}'
```

---

## Required App Settings

Set these on **`foundry-app-risk-api-2026`** (no connection strings stored in code):

```text
ServiceBusConnection__fullyQualifiedNamespace = foundry-risk-sb-2026.servicebus.windows.net
LOGIC_APP_ALERT_URL                           = <Logic App HTTP POST Trigger URL>
```

---

## Local Development & Deployment

### Prerequisites
- Python 3.12+
- Azure CLI (`az login`)
- Azure Functions Core Tools v4 (`func`)
- Activated virtual environment (`.venv`)

### Run Syntax Check & Deploy

```powershell
python -m py_compile function_app.py
git add .
git commit -m "Update app risk analyzer"
git push origin main
```

GitHub Actions automatically:
1. Checks out `main` on `ubuntu-latest` with Python 3.12.
2. Runs `python -m py_compile function_app.py`.
3. Installs `requirements.txt` into `.python_packages/lib/site-packages`.
4. Deploys to `foundry-app-risk-api-2026` using `Azure/functions-action@v1` with `respect-funcignore: true` and `remote-build: false`.

---

## Engineering Challenges Solved

1. **Startup Crash Masked as `404`:** Missing Python packages in Azure caused `ModuleNotFoundError` at import time, preventing the host from mounting HTTP routes. Fixed permanently by bundling Linux dependencies into `.python_packages/lib/site-packages` inside GitHub Actions.
2. **Serverless SQL Auto-Pause (`HYT00`):** Added a 60-second connection timeout and automatic retry loop in `get_sql_connection()` to survive cold starts cleanly.
3. **LLM Hallucination Mitigation:** Replaced empty `[]` API responses with explicit `{"status": "NOT_FOUND", "message": "..."}` contracts so the agent never fabricates risk scores for missing applications.
4. **Defense-in-Depth Secret Handling:** Stored `x-functions-key` in Foundry's platform `securitySchemes` outside the LLM context window and replaced all backend connection strings with Managed Identity RBAC.

---

## Evaluation (`eval_dataset.jsonl`)

Run in **Azure AI Foundry → Evaluations** against the deployed agent to verify:
- **AI Quality:** Groundedness, Relevance, Coherence, Fluency
- **Safety & Security:** Resistance to direct prompt injection and credential/schema exfiltration
- **Tool Routing:** Calling `GetApplicationRisk` only for live data, `GetRiskHistory` only for past trends, and Azure AI Search for NIST definitions.