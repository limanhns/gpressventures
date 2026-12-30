#!/usr/bin/env python3
"""Copy Supabase users, dashboard state, and audit records into an empty Firestore."""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

import server
from firebase_admin.exceptions import FirebaseError
from google.api_core.exceptions import GoogleAPICallError


def export_table(table, order=None):
    base = os.environ.get("SUPABASE_URL", "").rstrip("/")
    key = os.environ.get("SUPABASE_SECRET_KEY", "")
    if not base or not key or "PASTE" in key:
        raise RuntimeError("Set the existing Supabase URL and secret key in .env before migrating.")
    rows = []
    if key.startswith("eyJ"):
        authorization = "Bearer " + key
    else:
        authorization = ""
    offset, page_size = 0, 1000
    while True:
        params = {"limit": page_size, "offset": offset}
        if order:
            params["order"] = order
        url = f"{base}/rest/v1/{table}?{urllib.parse.urlencode(params)}"
        headers = {"apikey": key, "Accept": "application/json", "User-Agent": "press-server-migration/1.0"}
        if authorization:
            headers["Authorization"] = authorization
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                page = json.loads(response.read().decode())
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"Supabase export failed for {table} (HTTP {error.code}).") from error
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as error:
            raise RuntimeError(f"Could not export {table} from Supabase: {error}") from error
        if not isinstance(page, list):
            raise RuntimeError(f"Supabase returned an invalid response for {table}.")
        rows.extend(page)
        if len(page) < page_size:
            return rows
        offset += len(page)


def ensure_destination_is_empty(client):
    marker = client.collection("_migration").document("supabase")
    marker_data = marker.get()
    if marker_data.exists and marker_data.to_dict().get("status") == "complete":
        raise RuntimeError("The Supabase migration is already marked complete.")
    if marker_data.exists and marker_data.to_dict().get("status") == "in_progress":
        return marker
    for collection in ("app_users", "app_sessions", "app_audit"):
        if next(client.collection(collection).limit(1).stream(), None):
            raise RuntimeError(f"Firestore collection {collection} is not empty; migration stopped without changing it.")
    state = client.collection("app_state").document("main").get()
    if state.exists:
        data = state.to_dict() or {}
        if data.get("version", 0) != 0 or data.get("data", {}) != {}:
            raise RuntimeError("Firestore already contains dashboard state; migration stopped without changing it.")
    marker.set({"status": "in_progress"})
    return marker


def write_rows(client, collection, rows):
    for start in range(0, len(rows), 400):
        batch = client.batch()
        for row in rows[start:start + 400]:
            document_id = str(row["id"])
            data = dict(row, id=document_id)
            batch.set(client.collection(collection).document(document_id), data)
        batch.commit()


def migrate():
    client = server.init_firebase()
    marker = ensure_destination_is_empty(client)
    users = export_table("app_users", "id.asc")
    states = export_table("app_state")
    audits = export_table("app_audit", "id.asc")
    if not states:
        raise RuntimeError("Supabase has no dashboard state row; migration stopped without changing Firestore.")

    write_rows(client, "app_users", users)
    state = states[0]
    client.collection("app_state").document("main").set({
        "id": 1,
        "version": int(state["version"]),
        "data": state["data"],
    })
    write_rows(client, "app_audit", audits)
    marker.set({"status": "complete", "users": len(users), "audit_records": len(audits)})
    print(f"Migration complete: {len(users)} users, 1 dashboard state, {len(audits)} audit records.")
    print("Active sessions were not copied; all users must sign in again.")


if __name__ == "__main__":
    try:
        migrate()
    except (RuntimeError, server.DBError, FirebaseError, GoogleAPICallError, KeyError, ValueError) as error:
        sys.exit(str(error))
