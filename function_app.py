import azure.functions as func
import logging
import json
import requests
from datetime import datetime, timezone
from azure.identity import DefaultAzureCredential
import struct
import pyodbc
import os

import uuid
from datetime import datetime, timezone
from azure.servicebus import ServiceBusClient, ServiceBusMessage

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)

def get_graph_headers():
    # Uses System-Assigned Managed Identity in Azure, local.settings.json locally
    credential = DefaultAzureCredential()
    token = credential.get_token("https://graph.microsoft.com/.default")
    return {
        "Authorization": f"Bearer {token.token}",
        "Content-Type": "application/json"
    }

import uuid
from azure.data.tables import TableServiceClient

def log_risk_scan(results):
    try:
        credential = DefaultAzureCredential()
        table_service = TableServiceClient(
            endpoint="https://foundrydlproject.table.core.windows.net",
            credential=credential
        )
        table_client = table_service.create_table_if_not_exists(table_name="AppRiskAuditLog")

        for item in results:
            entity = {
                "PartitionKey": item["riskLevel"],
                "RowKey": f"{item['appId']}_{uuid.uuid4().hex[:8]}",
                "DisplayName": item["displayName"],
                "AppId": item["appId"],
                "RiskScore": item["riskScore"],
                "RiskLevel": item["riskLevel"],
                "OwnerCount": item["ownerCount"] if item["ownerCount"] is not None else -1,
                "Findings": "; ".join(item["findings"]),
                "ScannedAtUtc": datetime.now(timezone.utc).isoformat()
            }
            table_client.upsert_entity(entity)
    except Exception as e:
        logging.warning(f"Audit log write skipped/failed: {e}")


SQL_SERVER = "foundry-risk-sql-2026.database.windows.net"
SQL_DATABASE = "GovernanceRiskDB"

import time

def get_sql_connection(retries=2, delay=10):
    credential = DefaultAzureCredential()
    token_bytes = credential.get_token("https://database.windows.net/.default").token.encode("utf-16-le")
    token_struct = struct.pack(f"<I{len(token_bytes)}s", len(token_bytes), token_bytes)
    SQL_COPT_SS_ACCESS_TOKEN = 1256

    conn_str = (
        "DRIVER={ODBC Driver 18 for SQL Server};"
        f"SERVER={SQL_SERVER};"
        f"DATABASE={SQL_DATABASE};"
        "Encrypt=yes;TrustServerCertificate=no;Connection Timeout=60;"
    )

    for attempt in range(retries + 1):
        try:
            return pyodbc.connect(conn_str, attrs_before={SQL_COPT_SS_ACCESS_TOKEN: token_struct})
        except pyodbc.OperationalError as e:
            if "HYT00" in str(e) and attempt < retries:
                logging.warning(f"SQL database waking up (attempt {attempt + 1}), retrying in {delay}s...")
                time.sleep(delay)
            else:
                raise

def log_to_sql(results):
    try:
        with get_sql_connection() as conn:
            cursor = conn.cursor()
            for item in results:
                app_id = item["appId"]

                # 1. Upsert into dbo.Applications
                cursor.execute("""
                    MERGE dbo.Applications AS target
                    USING (SELECT ? AS AppId, ? AS DisplayName, ? AS SignInAudience) AS src
                    ON target.AppId = src.AppId
                    WHEN MATCHED THEN
                        UPDATE SET DisplayName = src.DisplayName,
                                   SignInAudience = src.SignInAudience,
                                   LastScannedUtc = SYSUTCDATETIME()
                    WHEN NOT MATCHED THEN
                        INSERT (AppId, DisplayName, SignInAudience)
                        VALUES (src.AppId, src.DisplayName, src.SignInAudience);
                """, app_id, item["displayName"], item["signInAudience"])

                # 2. Insert into dbo.RiskScans and capture the new ScanId
                cursor.execute("""
                    INSERT INTO dbo.RiskScans (AppId, RiskScore, RiskLevel, SecretCount, CertificateCount, OwnerCount)
                    OUTPUT INSERTED.ScanId
                    VALUES (?, ?, ?, ?, ?, ?);
                """, app_id, item["riskScore"], item["riskLevel"], item["secretCount"], item["certificateCount"], item["ownerCount"])
                scan_id = cursor.fetchone()[0]

                # 3. Insert each finding into dbo.ScanFindings
                for finding in item["findings"]:
                    cursor.execute("""
                        INSERT INTO dbo.ScanFindings (ScanId, FindingText)
                        VALUES (?, ?);
                    """, scan_id, finding[:1000])

            conn.commit()
    except Exception as e:
        logging.warning(f"Azure SQL audit write skipped/failed: {e}")

def evaluate_app_risk(app_obj, headers):
    now = datetime.now(timezone.utc)
    findings = []
    risk_score = 0

    app_id = app_obj.get("id")
    display_name = app_obj.get("displayName", "Unknown")
    audience = app_obj.get("signInAudience", "Unknown")
    passwords = app_obj.get("passwordCredentials", [])
    certs = app_obj.get("keyCredentials", [])

    # 1. Check multi-tenant audience
    if audience in ("AzureADMultipleOrgs", "AzureADandPersonalMicrosoftAccount", "PersonalMicrosoftAccount"):
        findings.append(f"Broad sign-in audience detected: {audience}")
        risk_score += 2

    # 2. Check secret (passwordCredentials) expiry & lifetime
    expired_secrets = 0
    expiring_soon_secrets = 0
    long_lived_secrets = 0

    for cred in passwords:
        end_str = cred.get("endDateTime")
        start_str = cred.get("startDateTime")
        if end_str:
            end_dt = datetime.fromisoformat(end_str.replace("Z", "+00:00"))
            days_left = (end_dt - now).days
            if days_left < 0:
                expired_secrets += 1
                findings.append(f"Expired client secret (ended {end_dt.strftime('%Y-%m-%d')})")
                risk_score += 3
            elif days_left <= 30:
                expiring_soon_secrets += 1
                findings.append(f"Client secret expiring soon ({days_left} days left)")
                risk_score += 2

        if start_str and end_str:
            start_dt = datetime.fromisoformat(start_str.replace("Z", "+00:00"))
            end_dt = datetime.fromisoformat(end_str.replace("Z", "+00:00"))
            if (end_dt - start_dt).days > 180:
                long_lived_secrets += 1
                findings.append(f"Long-lived client secret (>180 days lifetime)")
                risk_score += 1

    # 3. Check multiple active secrets
    if len(passwords) > 1:
        findings.append(f"Multiple client secrets configured ({len(passwords)} total)")
        risk_score += 1

    # 4. Check certificate expiry
    for cert in certs:
        end_str = cert.get("endDateTime")
        if end_str:
            end_dt = datetime.fromisoformat(end_str.replace("Z", "+00:00"))
            if (end_dt - now).days < 0:
                findings.append(f"Expired certificate (ended {end_dt.strftime('%Y-%m-%d')})")
                risk_score += 3

    # 5. Check application owners (Orphaned app detection)
    owner_count = None
    owners_url = f"https://graph.microsoft.com/v1.0/applications/{app_id}/owners?$select=id,displayName,userPrincipalName"
    owner_resp = requests.get(owners_url, headers=headers, timeout=15)
    if owner_resp.status_code == 200:
        owners = owner_resp.json().get("value", [])
        owner_count = len(owners)
        if owner_count == 0:
            findings.append("Orphaned application: No owners assigned")
            risk_score += 2
    else:
        findings.append(f"Could not verify owners (HTTP {owner_resp.status_code})")

    # Calculate final risk level
    if risk_score >= 5 or expired_secrets > 0:
        risk_level = "CRITICAL"
    elif risk_score >= 3:
        risk_level = "HIGH"
    elif risk_score >= 1:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "displayName": display_name,
        "appId": app_obj.get("appId"),
        "signInAudience": audience,
        "secretCount": len(passwords),
        "certificateCount": len(certs),
        "ownerCount": owner_count,
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "findings": findings if findings else ["No security issues detected"]
    }

@app.route(route="GetApplicationRisk", methods=["POST"])
def get_application_risk(req: func.HttpRequest) -> func.HttpResponse:
    logging.info("GetApplicationRisk triggered.")

    try:
        body = req.get_json()
        app_name = body.get("appName", "")
    except ValueError:
        app_name = ""

    try:
        headers = get_graph_headers()
        url = (
            "https://graph.microsoft.com/v1.0/applications"
            "?$select=id,appId,displayName,passwordCredentials,keyCredentials,signInAudience"
        )
        if app_name:
            safe_name = app_name.replace("'", "''")
            url += f"&$filter=startswith(displayName,'{safe_name}')"

        resp = requests.get(url, headers=headers, timeout=30)
        if resp.status_code != 200:
            return func.HttpResponse(
                json.dumps({"error": resp.text}),
                status_code=resp.status_code,
                mimetype="application/json"
            )

        apps = resp.json().get("value", [])
        results = [evaluate_app_risk(a, headers) for a in apps]

        results = [evaluate_app_risk(a, headers) for a in apps]
        log_risk_scan(results)
        log_to_sql(results)

        return func.HttpResponse(
            json.dumps({"applications": results, "totalEvaluated": len(results)}),
            status_code=200,
            mimetype="application/json"
        )
    except Exception as e:
        logging.error(str(e))
        return func.HttpResponse(
            json.dumps({"error": str(e)}),
            status_code=500,
            mimetype="application/json"
        )

@app.route(route="GetRiskHistory", methods=["POST"], auth_level=func.AuthLevel.FUNCTION)
def get_risk_history(req: func.HttpRequest) -> func.HttpResponse:
    logging.info("GetRiskHistory triggered.")
    try:
        body = req.get_json() if req.get_body() else {}
    except ValueError:
        body = {}

    app_name = (body.get("appName") or "").strip()
    try:
        limit = int(body.get("limit", 10))
        limit = max(1, min(limit, 50))
    except (ValueError, TypeError):
        limit = 10

    try:
        with get_sql_connection() as conn:
            cursor = conn.cursor()

            if app_name:
                query = """
                    SELECT TOP (?)
                        a.AppId,
                        a.DisplayName,
                        s.ScanId,
                        s.RiskScore,
                        s.RiskLevel,
                        s.SecretCount,
                        s.CertificateCount,
                        s.OwnerCount,
                        s.ScannedAtUtc
                    FROM dbo.RiskScans s
                    JOIN dbo.Applications a ON s.AppId = a.AppId
                    WHERE LOWER(a.DisplayName) LIKE LOWER(?)
                    ORDER BY s.ScannedAtUtc DESC;
                """
                cursor.execute(query, limit, f"%{app_name}%")
            else:
                query = """
                    SELECT TOP (?)
                        a.AppId,
                        a.DisplayName,
                        s.ScanId,
                        s.RiskScore,
                        s.RiskLevel,
                        s.SecretCount,
                        s.CertificateCount,
                        s.OwnerCount,
                        s.ScannedAtUtc
                    FROM dbo.RiskScans s
                    JOIN dbo.Applications a ON s.AppId = a.AppId
                    ORDER BY s.ScannedAtUtc DESC;
                """
                cursor.execute(query, limit)

            rows = cursor.fetchall()
            if not rows:
                return func.HttpResponse(
                    json.dumps({
                        "status": "NOT_FOUND",
                        "query": app_name or "ALL",
                        "message": "No historical scan records matched this query in GovernanceRiskDB."
                    }),
                    mimetype="application/json",
                    status_code=200
                )

            history = []
            for r in rows:
                scan_id = r.ScanId
                cursor.execute(
                    "SELECT FindingText FROM dbo.ScanFindings WHERE ScanId = ?;",
                    scan_id
                )
                findings = [f.FindingText for f in cursor.fetchall()]

                history.append({
                    "appId": str(r.AppId),
                    "displayName": r.DisplayName,
                    "scanId": scan_id,
                    "riskScore": r.RiskScore,
                    "riskLevel": r.RiskLevel,
                    "secretCount": r.SecretCount,
                    "certificateCount": r.CertificateCount,
                    "ownerCount": r.OwnerCount,
                    "scannedAtUtc": r.ScannedAtUtc.isoformat() if r.ScannedAtUtc else None,
                    "findings": findings
                })

            return func.HttpResponse(
                json.dumps({"status": "OK", "count": len(history), "history": history}),
                mimetype="application/json",
                status_code=200
            )

    except Exception as e:
        logging.error(f"GetRiskHistory SQL query failed: {e}")
        return func.HttpResponse(
            json.dumps({"status": "ERROR", "message": "Failed to query GovernanceRiskDB."}),
            mimetype="application/json",
            status_code=500
        )
    
#Azure Service Bus configuration
SB_NAMESPACE = "foundry-risk-sb-2026.servicebus.windows.net"
SB_QUEUE_NAME = "risk-scan-jobs"

@app.route(route="QueueTenantScan", methods=["POST"], auth_level=func.AuthLevel.FUNCTION)
def queue_tenant_scan(req: func.HttpRequest) -> func.HttpResponse:
    logging.info("QueueTenantScan triggered.")
    try:
        body = req.get_json() if req.get_body() else {}
    except ValueError:
        body = {}

    job_id = str(uuid.uuid4())
    app_name = (body.get("appName") or "").strip()

    payload = {
        "jobId": job_id,
        "appName": app_name,
        "requestedAtUtc": datetime.now(timezone.utc).isoformat()
    }

    try:
        credential = DefaultAzureCredential()
        with ServiceBusClient(fully_qualified_namespace=SB_NAMESPACE, credential=credential) as sb_client:
            with sb_client.get_queue_sender(queue_name=SB_QUEUE_NAME) as sender:
                sender.send_messages(ServiceBusMessage(json.dumps(payload), message_id=job_id))

        return func.HttpResponse(
            json.dumps({
                "status": "QUEUED",
                "jobId": job_id,
                "queue": SB_QUEUE_NAME,
                "message": "Tenant risk scan has been queued for background processing."
            }),
            mimetype="application/json",
            status_code=202
        )
    except Exception as e:
        logging.error(f"Failed to enqueue scan job {job_id}: {e}")
        return func.HttpResponse(
            json.dumps({"status": "ERROR", "message": "Failed to queue scan job."}),
            mimetype="application/json",
            status_code=500
        )


@app.service_bus_queue_trigger(
    arg_name="msg",
    queue_name="risk-scan-jobs",
    connection="ServiceBusConnection"
)
def process_risk_scan(msg: func.ServiceBusMessage) -> None:
    raw = msg.get_body().decode("utf-8")
    job = json.loads(raw)
    job_id = job.get("jobId", "unknown")
    app_name = job.get("appName", "")
    logging.info(f"ProcessRiskScan started for jobId={job_id}, appName='{app_name}'")

    headers = get_graph_headers()
    url = "https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName,signInAudience,passwordCredentials,keyCredentials"
    resp = requests.get(url, headers=headers, timeout=30)
    resp.raise_for_status()
    apps = resp.json().get("value", [])

    if app_name:
        apps = [a for a in apps if app_name.lower() in (a.get("displayName") or "").lower()]

    results = [evaluate_app_risk(a, headers) for a in apps]
    log_risk_scan(results)
    log_to_sql(results)
    send_high_risk_alert(job_id, results)
    logging.info(f"ProcessRiskScan completed jobId={job_id}: processed {len(results)} apps.")


def send_high_risk_alert(job_id: str, results: list):
    alert_url = os.environ.get("LOGIC_APP_ALERT_URL")
    if not alert_url:
        return

    high_risk = [r for r in results if r.get("riskLevel") in ("CRITICAL", "HIGH")]
    if not high_risk:
        return

    lines = []
    for r in high_risk:
        findings_str = "; ".join(r.get("findings", [])) or "No details"
        lines.append(f"- {r['displayName']} [{r['riskLevel']} / Score {r['riskScore']}]: {findings_str}")

    payload = {
        "jobId": job_id,
        "scannedAtUtc": datetime.now(timezone.utc).isoformat(),
        "highRiskCount": len(high_risk),
        "summaryText": "\n".join(lines)
    }

    try:
        resp = requests.post(alert_url, json=payload, timeout=15)
        resp.raise_for_status()
        logging.info(f"Logic App alert sent for jobId={job_id} ({len(high_risk)} apps).")
    except Exception as e:
        logging.warning(f"Failed to send Logic App alert for jobId={job_id}: {e}")