import json
from pathlib import Path
import msal
import requests

# Load credentials from local.settings.json in the same folder
settings_path = Path(__file__).parent / "local.settings.json"
with open(settings_path, "r", encoding="utf-8") as f:
    values = json.load(f).get("Values", {})

TENANT_ID = values.get("AZURE_TENANT_ID")
CLIENT_ID = values.get("AZURE_CLIENT_ID")
CLIENT_SECRET = values.get("AZURE_CLIENT_SECRET")

if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
    raise RuntimeError("Missing AZURE_TENANT_ID, AZURE_CLIENT_ID, or AZURE_CLIENT_SECRET in local.settings.json")

AUTHORITY = f"https://login.microsoftonline.com/{TENANT_ID}"
# App-only auth MUST use /.default instead of individual permission names
SCOPES = ["https://graph.microsoft.com/.default"]

app = msal.ConfidentialClientApplication(
    client_id=CLIENT_ID,
    client_credential=CLIENT_SECRET,
    authority=AUTHORITY
)

result = app.acquire_token_for_client(scopes=SCOPES)

if "access_token" not in result:
    raise RuntimeError(
        f"Authentication failed: {result.get('error')} - {result.get('error_description')}"
    )
print(result)
print("Authentication successful!")

headers = {
    "Authorization": f"Bearer {result['access_token']}"
}

url = "https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName,createdDateTime&$top=10"
response = requests.get(url, headers=headers, timeout=30)

if response.status_code != 200:
    raise RuntimeError(
        f"Graph API failed: {response.status_code} - {response.text}"
    )

applications = response.json().get("value", [])
print(f"\nApplications retrieved: {len(applications)}")

for application in applications:
    print(
        application.get("displayName"),
        "|",
        application.get("appId")
    )