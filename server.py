#!/usr/bin/env python3
"""Printing press server: sign-in, user management and shared data stored in Firestore.
  python server.py               start the server
  python server.py reset-admin   restore the default admin login if you are locked out
"""
import base64, hashlib, hmac, html, json, os, secrets, sys, threading, time
import urllib.parse
from datetime import datetime, timezone
import firebase_admin
from firebase_admin import credentials, firestore
from firebase_admin.exceptions import FirebaseError
from google.api_core.exceptions import GoogleAPICallError
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))

def load_env():
    path = os.path.join(HERE, ".env")
    if os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"\''))

load_env()
FIREBASE_PROJECT_ID = os.environ.get("FIREBASE_PROJECT_ID", "global-press-ventures")
FIREBASE_SERVICE_ACCOUNT_JSON = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "")
FIREBASE_SERVICE_ACCOUNT_FILE = os.environ.get("FIREBASE_SERVICE_ACCOUNT_FILE", "")
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))
SECURE = os.environ.get("SECURE_COOKIE", "0") == "1"
DEFAULT_LOGIN = "English@123456"   # username and password; must be changed at first sign-in
SESSION_SECONDS = 8 * 3600
MAX_BODY = 1_000_000
FAILS = {}
FAILS_LOCK = threading.Lock()

# ---------- database (Firestore Admin SDK) ----------
class DBError(Exception):
    pass

FIRESTORE = None

def init_firebase():
    global FIRESTORE
    try:
        if FIREBASE_SERVICE_ACCOUNT_JSON:
            cred = credentials.Certificate(json.loads(FIREBASE_SERVICE_ACCOUNT_JSON))
        elif FIREBASE_SERVICE_ACCOUNT_FILE or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"):
            path = FIREBASE_SERVICE_ACCOUNT_FILE or os.environ["GOOGLE_APPLICATION_CREDENTIALS"]
            if not os.path.isabs(path):
                path = os.path.join(HERE, path)
            cred = credentials.Certificate(path)
        else:
            raise DBError("Set FIREBASE_SERVICE_ACCOUNT_JSON or FIREBASE_SERVICE_ACCOUNT_FILE.")
        try:
            firebase_admin.get_app()
        except ValueError:
            firebase_admin.initialize_app(cred, {"projectId": FIREBASE_PROJECT_ID})
        FIRESTORE = firestore.client()
        return FIRESTORE
    except (OSError, ValueError, FirebaseError, GoogleAPICallError) as x:
        raise DBError(f"Could not initialize Firebase: {x}") from x

def firebase_db():
    if FIRESTORE is None:
        raise DBError("Firebase is not initialized.")
    return FIRESTORE

def parse_filter(value):
    op, sep, expected = value.partition(".")
    if not sep or op not in ("eq", "neq", "gt", "lt", "is"):
        raise ValueError("Invalid database filter")
    return op, expected

def matches(row, query):
    for key, value in (query or {}).items():
        if key in ("select", "limit", "order"):
            continue
        op, expected = parse_filter(value)
        actual = row.get(key)
        if isinstance(actual, bool):
            expected = expected.lower() == "true"
        elif isinstance(actual, (int, float)):
            try:
                expected = type(actual)(expected)
            except ValueError:
                return False
        if op == "eq" and actual != expected:
            return False
        if op == "neq" and actual == expected:
            return False
        if op == "gt" and not (actual is not None and actual > expected):
            return False
        if op == "lt" and not (actual is not None and actual < expected):
            return False
        if op == "is" and actual is not expected:
            return False
    return True

def firestore_ref(table, doc_id):
    if table not in ("app_users", "app_sessions", "app_state", "app_audit", "app_order_requests",
                     "app_profile_requests"):
        raise ValueError("Unknown collection")
    if table == "app_state":
        doc_id = "main"
    return firebase_db().collection(table).document(str(doc_id))

def firestore_rows(table, query=None):
    query = query or {}
    collection = firebase_db().collection(table)
    docs = None
    for key in ("id", "token_hash"):
        raw = query.get(key, "")
        if raw.startswith("eq."):
            doc_id = raw[3:]
            if table == "app_state" or (table == "app_sessions" and key == "token_hash") or (
                table == "app_users" and key == "id"
            ):
                doc = firestore_ref(table, doc_id).get()
                docs = [doc] if doc.exists else []
                break
    if docs is None and table == "app_users" and query.get("username", "").startswith("eq."):
        docs = collection.where(filter=firestore.FieldFilter("username", "==", query["username"][3:])).stream()
    if docs is None and table == "app_sessions" and query.get("user_id", "").startswith("eq."):
        docs = collection.where(filter=firestore.FieldFilter("user_id", "==", query["user_id"][3:])).stream()
    if docs is None and table == "app_sessions":
        for key in ("expires",):
            raw = query.get(key, "")
            if raw.startswith(("gt.", "lt.")):
                op, expected = parse_filter(raw)
                docs = collection.where(filter=firestore.FieldFilter(
                    key, ">" if op == "gt" else "<", int(expected)
                )).stream()
                break
    if docs is None:
        order = query.get("order", "")
        if order:
            key, _, direction = order.partition(".")
            ordered = collection.order_by(
                key, direction=firestore.Query.DESCENDING if direction == "desc" else firestore.Query.ASCENDING
            )
            if "limit" in query:
                ordered = ordered.limit(int(query["limit"]))
            docs = ordered.stream()
        else:
            docs = collection.stream()
    rows = []
    for doc in docs:
        row = doc.to_dict() or {}
        row.setdefault("id", doc.id)
        if matches(row, query):
            rows.append(row)
    if "order" in query:
        key, _, direction = query["order"].partition(".")
        rows.sort(key=lambda row: row.get(key, ""), reverse=direction == "desc")
    if "limit" in query:
        rows = rows[:int(query["limit"])]
    return rows

def db(method, table, query=None, body=None, prefer="return=representation"):
    try:
        if method == "GET":
            return firestore_rows(table, query)
        if method == "POST":
            data = dict(body or {})
            if table == "app_users":
                data.setdefault("disabled", False)
                data.setdefault("must_change", True)
            if table == "app_sessions":
                ref = firestore_ref(table, data["token_hash"])
            elif table == "app_state":
                ref = firestore_ref(table, "main")
            else:
                ref = firebase_db().collection(table).document()
            data["id"] = ref.id if table != "app_state" else 1
            if table == "app_audit":
                data["at"] = datetime.now(timezone.utc).isoformat()
            ref.set(data)
            return [data] if prefer != "return=minimal" else []
        rows = firestore_rows(table, query)
        if method == "PATCH":
            if table == "app_state" and "version" in (query or {}):
                ref = firestore_ref(table, "main")
                transaction = firebase_db().transaction()

                @firestore.transactional
                def update_state(tx):
                    snapshot = ref.get(transaction=tx)
                    if not snapshot.exists or not matches(snapshot.to_dict(), query):
                        return False
                    tx.update(ref, body or {})
                    return True

                return [body or {}] if update_state(transaction) else []
            updated = []
            for row in rows:
                ref = firestore_ref(table, row["id"])
                ref.update(body or {})
                updated.append(dict(row, **(body or {})))
            return updated
        if method == "DELETE":
            for row in rows:
                firestore_ref(table, row["id"]).delete()
            return rows
        raise ValueError("Unsupported database operation")
    except (FirebaseError, GoogleAPICallError) as x:
        raise DBError(f"Firestore operation failed on {table}: {x}") from x

def audit(who, action):
    db("POST", "app_audit", body={"who": who, "action": action}, prefer="return=minimal")

def ensure_state():
    ref = firestore_ref("app_state", "main")
    transaction = firebase_db().transaction()

    @firestore.transactional
    def create_state(tx):
        if not ref.get(transaction=tx).exists:
            tx.create(ref, {"id": 1, "version": 0, "data": {}})

    create_state(transaction)

# ---------- passwords and sessions ----------
def hash_password(pw, salt=None, rounds=600_000):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, rounds)
    return f"{rounds}${base64.b64encode(salt).decode()}${base64.b64encode(h).decode()}"

def check_password(pw, stored):
    rounds, salt, _ = stored.split("$")
    return hmac.compare_digest(hash_password(pw, base64.b64decode(salt), int(rounds)), stored)

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def ensure_admin(reset=False):
    if reset:
        row = {"password_hash": hash_password(DEFAULT_LOGIN), "role": "admin",
               "disabled": False, "must_change": True}
        found = db("GET", "app_users", {"username": "eq." + DEFAULT_LOGIN})
        if found:
            db("PATCH", "app_users", {"id": f"eq.{found[0]['id']}"}, row)
            db("DELETE", "app_sessions", {"user_id": f"eq.{found[0]['id']}"})
        else:
            db("POST", "app_users", body=dict(row, username=DEFAULT_LOGIN))
    elif not db("GET", "app_users", {"select": "id", "limit": 1}):
        db("POST", "app_users", body={"username": DEFAULT_LOGIN, "role": "admin",
                                      "password_hash": hash_password(DEFAULT_LOGIN)})
        print("Created the default admin. Sign in and change the password now.")

# ---------- data cleaning ----------
NUMERIC = {"b": ("p", "a"), "o": ("pr", "dp", "qty", "w", "l", "use"), "m": ("c", "v", "l", "r", "p"), "s": ("q", "m")}
ADMIN_ONLY_STATE_KEYS = {"b", "m", "s", "cur"}
HIDDEN_STATE_KEYS = {"b", "m", "s"}
ORDER_PRIVATE_FIELDS = {"matId", "use", "unit", "pendingRequestId", "stockTracked", "pendingChange"}
ORDER_REQUEST_FIELDS = {"c", "ph", "ty", "n", "qty", "w", "l", "pr", "dp", "d", "st"}
ORDER_TYPES = {"Banner", "Uniform", "ID card", "Plastic print", "Other"}
ORDER_STAGES = {"Order", "Design", "Approval", "Production", "Quality check", "Ready", "Delivered"}

class OrderApprovalRequiredError(Exception):
    pass

class OrderRequestError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


class ProfileRequestError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def clean(value):
    """Remove characters that could be used to inject HTML into the dashboard."""
    if isinstance(value, str):
        return value.replace("<", "\u2039").replace(">", "\u203a")[:2000]
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    return value

def number(v):
    try:
        n = float(v)
    except (TypeError, ValueError, OverflowError):
        return 0
    if not -1e15 < n < 1e15:
        return 0
    return int(n) if n.is_integer() else n

def clean_state(data):
    if not isinstance(data, dict):
        raise ValueError("data must be an object")
    data = clean(data)
    for key in ("t", "b", "p", "o", "s", "m"):
        if key in data and not (isinstance(data[key], list) and all(isinstance(x, dict) for x in data[key])):
            raise ValueError(f"'{key}' must be a list of records")
    for key, fields in NUMERIC.items():
        for row in data.get(key, []):
            for f in fields:
                if f in row:
                    row[f] = number(row[f])
    if "cur" in data:
        data["cur"] = str(data["cur"]).replace('"', "")[:6]
    return data

def order_for_role(order, role):
    visible = dict(order)
    tracked = bool(visible.get("matId"))
    pending = bool(visible.get("pendingRequestId"))
    for key in ORDER_PRIVATE_FIELDS:
        visible.pop(key, None)
    if tracked:
        visible["stockTracked"] = True
    if pending:
        visible["pendingChange"] = True
    return visible

def state_for_role(data, role):
    if role == "admin":
        return data
    visible = {key: value for key, value in data.items() if key not in HIDDEN_STATE_KEYS}
    if "o" in visible:
        visible["o"] = [order_for_role(order, role) for order in visible["o"]]
    return visible

def state_for_save(data, stored, role):
    data = clean_state(data)
    if role != "admin":
        stored_orders, submitted_orders = stored.get("o", []), data.get("o", [])
        if len(submitted_orders) < len(stored_orders):
            raise OrderApprovalRequiredError
        preserved = []
        for index, previous in enumerate(stored_orders):
            submitted = dict(submitted_orders[index])
            expected = order_for_role(previous, role)
            for item in (submitted, expected):
                for key in ORDER_PRIVATE_FIELDS:
                    item.pop(key, None)
            if previous.get("id") and submitted.get("id") != previous["id"]:
                raise OrderApprovalRequiredError
            submitted_id = submitted.pop("id", None)
            expected.pop("id", None)
            if submitted != expected:
                raise OrderApprovalRequiredError
            saved_order = dict(previous)
            if not saved_order.get("id") and submitted_id:
                saved_order["id"] = submitted_id
            preserved.append(saved_order)
        order_ids = {order.get("id") for order in preserved if order.get("id")}
        for submitted in submitted_orders[len(stored_orders):]:
            order = dict(submitted)
            for key in ORDER_PRIVATE_FIELDS:
                order.pop(key, None)
            if not order.get("id"):
                order["id"] = secrets.token_urlsafe(12)
            if order["id"] in order_ids:
                raise OrderApprovalRequiredError
            order_ids.add(order["id"])
            preserved.append(order)
        data["o"] = preserved
        for key in ADMIN_ONLY_STATE_KEYS:
            if key in stored:
                data[key] = stored[key]
            else:
                data.pop(key, None)
    return data

def public_order(order):
    return {key: value for key, value in order.items() if key not in ORDER_PRIVATE_FIELDS}

def proposed_order(current, changes):
    if not isinstance(changes, dict) or not changes or set(changes) - ORDER_REQUEST_FIELDS:
        raise OrderRequestError(400, "invalid_order_changes")
    candidate = dict(public_order(current), **changes)
    candidate = clean_state({"o": [candidate]})["o"][0]
    if not str(candidate.get("c", "")).strip() or not str(candidate.get("n", "")).strip():
        raise OrderRequestError(400, "customer_and_details_required")
    if candidate.get("ty") not in ORDER_TYPES or candidate.get("st") not in ORDER_STAGES:
        raise OrderRequestError(400, "invalid_order_type_or_stage")
    if int(candidate.get("qty", 0)) != candidate.get("qty") or candidate.get("qty", 0) < 1:
        raise OrderRequestError(400, "invalid_order_quantity")
    if candidate.get("pr", 0) < 0 or candidate.get("dp", 0) < 0:
        raise OrderRequestError(400, "invalid_order_amount")
    if candidate["ty"] == "Banner" and (candidate.get("w", 0) <= 0 or candidate.get("l", 0) <= 0):
        raise OrderRequestError(400, "banner_dimensions_required")
    if current.get("matId") and candidate["ty"] != current.get("ty"):
        raise OrderRequestError(400, "tracked_product_type_locked")
    return public_order(candidate)

def create_order_request(username, payload):
    if not isinstance(payload, dict):
        raise OrderRequestError(400, "invalid_request")
    order_id, action = str(payload.get("orderId", "")), payload.get("action")
    if not order_id or action not in ("edit", "delete"):
        raise OrderRequestError(400, "invalid_request")
    request_ref = firebase_db().collection("app_order_requests").document()
    state_ref = firestore_ref("app_state", "main")
    transaction = firebase_db().transaction()

    @firestore.transactional
    def store_request(tx):
        snapshot = state_ref.get(transaction=tx)
        if not snapshot.exists:
            raise OrderRequestError(404, "state_not_found")
        state = snapshot.to_dict()
        data = state.get("data", {})
        orders = data.get("o", [])
        index = next((i for i, order in enumerate(orders) if order.get("id") == order_id), None)
        if index is None:
            raise OrderRequestError(404, "order_not_found")
        order = orders[index]
        if order.get("pendingRequestId"):
            raise OrderRequestError(409, "order_already_locked")
        after = proposed_order(order, payload.get("changes")) if action == "edit" else None
        if action == "edit" and order.get("matId") and order.get("ty") == "Banner":
            material = next((item for item in data.get("s", []) if item.get("id") == order["matId"]), None)
            if not material or str(material.get("u", "")).strip().lower() != "sq ft":
                raise OrderRequestError(409, "banner_stock_unit_invalid")
        request = {
            "id": request_ref.id,
            "order_id": order_id,
            "requested_by": username,
            "action": action,
            "status": "pending",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "before": public_order(order),
            "after": after,
        }
        order["pendingRequestId"] = request_ref.id
        version = int(state.get("version", 0)) + 1
        tx.update(state_ref, {"version": version, "data": data})
        tx.create(request_ref, request)
        return {"version": version, "orderRequest": request}

    try:
        return store_request(transaction)
    except OrderRequestError:
        raise
    except (FirebaseError, GoogleAPICallError) as x:
        raise DBError(f"Could not create order request: {x}") from x

def apply_order_request(data, request, decision):
    updated = dict(data)
    updated["o"] = [dict(order) for order in data.get("o", [])]
    updated["s"] = [dict(item) for item in data.get("s", [])]
    index = next((i for i, order in enumerate(updated["o"])
                  if order.get("id") == request.get("order_id")), None)
    if index is None:
        if decision == "approve":
            raise OrderRequestError(409, "order_not_found")
        return updated, False
    order = updated["o"][index]
    if order.get("pendingRequestId") != request.get("id"):
        if decision == "approve":
            raise OrderRequestError(409, "order_request_no_longer_current")
        return updated, False
    if decision == "reject":
        order.pop("pendingRequestId", None)
        return updated, True
    if request.get("action") == "delete":
        if order.get("matId"):
            material = next((item for item in updated["s"] if item.get("id") == order["matId"]), None)
            if not material:
                raise OrderRequestError(409, "tracked_material_not_found")
            used = round(float(order.get("use", 0) or 0) * float(order.get("qty", 1) or 1), 2)
            material["q"] = round(float(material.get("q", 0) or 0) + used, 2)
        updated["o"].pop(index)
        return updated, True
    if request.get("action") != "edit" or not isinstance(request.get("after"), dict):
        raise OrderRequestError(400, "invalid_order_request")
    changed = dict(order)
    changed.update(request["after"])
    if order.get("matId"):
        material = next((item for item in updated["s"] if item.get("id") == order["matId"]), None)
        if not material:
            raise OrderRequestError(409, "tracked_material_not_found")
        old_use = float(order.get("use", 0) or 0)
        new_use = (float(changed.get("w", 0) or 0) * float(changed.get("l", 0) or 0)
                   if changed.get("ty") == "Banner" else old_use)
        if changed.get("ty") == "Banner" and str(material.get("u", "")).strip().lower() != "sq ft":
            raise OrderRequestError(409, "banner_stock_unit_invalid")
        old_total = round(old_use * float(order.get("qty", 1) or 1), 2)
        new_total = round(new_use * float(changed.get("qty", 1) or 1), 2)
        material["q"] = round(float(material.get("q", 0) or 0) + old_total - new_total, 2)
        changed["use"] = round(new_use, 2)
    changed.pop("pendingRequestId", None)
    updated["o"][index] = changed
    return updated, True

def resolve_order_request(request_id, admin_name, decision):
    if decision not in ("approve", "reject"):
        raise OrderRequestError(400, "invalid_decision")
    request_ref = firestore_ref("app_order_requests", request_id)
    state_ref = firestore_ref("app_state", "main")
    transaction = firebase_db().transaction()

    @firestore.transactional
    def resolve(tx):
        request_snapshot = request_ref.get(transaction=tx)
        state_snapshot = state_ref.get(transaction=tx)
        if not request_snapshot.exists or not state_snapshot.exists:
            raise OrderRequestError(404, "order_request_not_found")
        request = request_snapshot.to_dict()
        if request.get("status") != "pending":
            raise OrderRequestError(409, "order_request_already_resolved")
        state = state_snapshot.to_dict()
        data, changed = apply_order_request(state.get("data", {}), request, decision)
        version = int(state.get("version", 0))
        if changed:
            version += 1
            tx.update(state_ref, {"version": version, "data": data})
        tx.update(request_ref, {
            "status": "approved" if decision == "approve" else "rejected",
            "resolved_by": admin_name,
            "resolved_at": datetime.now(timezone.utc).isoformat(),
        })
        return {"version": version, "status": "approved" if decision == "approve" else "rejected"}

    try:
        return resolve(transaction)
    except OrderRequestError:
        raise
    except (FirebaseError, GoogleAPICallError) as x:
        raise DBError(f"Could not resolve order request: {x}") from x


def profile_changes(user, payload):
    if not isinstance(payload, dict):
        raise ProfileRequestError(400, "invalid_request")
    changes = {}
    requested_username = str(payload.get("username", "")).strip()
    if requested_username:
        if not 1 <= len(requested_username) <= 60:
            raise ProfileRequestError(400, "invalid_username")
        if requested_username != user["username"]:
            changes["username"] = requested_username

    new_password = str(payload.get("newPassword", ""))
    confirm_password = str(payload.get("confirmPassword", ""))
    if new_password or confirm_password:
        if not 10 <= len(new_password) <= 200:
            raise ProfileRequestError(400, "invalid_password")
        if new_password != confirm_password:
            raise ProfileRequestError(400, "password_mismatch")
        if (new_password in (DEFAULT_LOGIN, user["username"], requested_username)
                or check_password(new_password, user["password_hash"])):
            raise ProfileRequestError(400, "password_not_distinct")
        changes["password_hash"] = hash_password(new_password)
    if not changes:
        raise ProfileRequestError(400, "no_changes")
    return changes


def public_profile_request(request):
    result = dict(request)
    result["password_change_requested"] = bool(
        result.get("password_change_requested") or result.get("password_hash")
    )
    result.pop("password_hash", None)
    return result


def create_profile_request(user, changes):
    pending = db("GET", "app_profile_requests", {
        "user_id": "eq." + user["id"], "status": "eq.pending",
    })
    if pending:
        raise ProfileRequestError(409, "profile_request_pending")
    request = {
        "user_id": user["id"],
        "requested_by": user["username"],
        "requested_username": changes.get("username", ""),
        "password_hash": changes.get("password_hash", ""),
        "password_change_requested": bool(changes.get("password_hash")),
        "status": "pending",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    created = db("POST", "app_profile_requests", body=request)[0]
    audit(user["username"], "requested profile change")
    return public_profile_request(created)


def resolve_profile_request(request_id, admin_name, decision):
    if decision not in ("approve", "reject"):
        raise ProfileRequestError(400, "invalid_decision")
    request_ref = firestore_ref("app_profile_requests", request_id)
    transaction = firebase_db().transaction()

    @firestore.transactional
    def resolve(tx):
        request_snapshot = request_ref.get(transaction=tx)
        if not request_snapshot.exists:
            raise ProfileRequestError(404, "profile_request_not_found")
        request = request_snapshot.to_dict()
        if request.get("status") != "pending":
            raise ProfileRequestError(409, "profile_request_already_resolved")
        status = "rejected"
        if decision == "approve":
            user_id = request.get("user_id", "")
            user_ref = firestore_ref("app_users", user_id)
            user_snapshot = user_ref.get(transaction=tx)
            if not user_snapshot.exists:
                raise ProfileRequestError(404, "profile_user_not_found")
            changes = {}
            requested_username = request.get("requested_username", "")
            if requested_username:
                query = firebase_db().collection("app_users").where(
                    filter=firestore.FieldFilter("username", "==", requested_username)
                )
                if any(doc.id != user_id for doc in tx.get(query)):
                    raise ProfileRequestError(409, "username_taken")
                changes["username"] = requested_username
            password_hash = request.get("password_hash", "")
            if password_hash:
                changes["password_hash"] = password_hash
                changes["must_change"] = False
            if not changes:
                raise ProfileRequestError(400, "empty_profile_request")
            tx.update(user_ref, changes)
            status = "approved"
        tx.update(request_ref, {
            "status": status,
            "resolved_by": admin_name,
            "resolved_at": datetime.now(timezone.utc).isoformat(),
            "password_hash": "",
        })
        return request, status

    try:
        request, status = resolve(transaction)
    except ProfileRequestError:
        raise
    except (FirebaseError, GoogleAPICallError) as x:
        raise DBError(f"Could not resolve profile request: {x}") from x
    if decision == "approve" and request.get("password_hash"):
        db("DELETE", "app_sessions", {"user_id": "eq." + request["user_id"]})
    audit(admin_name, f"{status} profile request from {request.get('requested_by', '')}")
    return {"status": status}

# ---------- pages ----------
e = lambda s: html.escape(str(s), quote=True)
CSS = """<style>
:root{color-scheme:light;--bg:#f2f5f8;--card:#fff;--ink:#17212e;--mut:#64748b;--line:#dce4ec;--acc:#087e78;--bad:#b42318;--shadow:0 12px 32px #17212e10}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#10151c;--card:#19212b;--ink:#e8edf3;--mut:#9aa7b7;--line:#2c3745;--acc:#4cc3bc;--bad:#ff8a7e;--shadow:0 12px 32px #0003}}
*{box-sizing:border-box}body{font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;background:radial-gradient(ellipse at 50% -20%,#087e7815,transparent 55%),var(--bg);color:var(--ink);max-width:980px;margin:auto;padding:24px 16px 48px}
h1{font-size:clamp(1.45rem,3vw,1.9rem);letter-spacing:-.03em;margin:0 0 16px}h2{font-size:1.08rem;margin:0 0 12px}a{color:var(--acc);font-weight:650}
.card{background:var(--card);border:1px solid var(--line);border-radius:15px;padding:18px;margin-bottom:14px;overflow-x:auto;box-shadow:var(--shadow)}
input,select,button,textarea{font:inherit;padding:9px 11px;border:1px solid var(--line);border-radius:9px;max-width:100%;background:var(--card);color:var(--ink)}
input:focus-visible,select:focus-visible,button:focus-visible,textarea:focus-visible,a:focus-visible{outline:3px solid #087e784d;outline-offset:2px}
button{background:var(--acc);border-color:var(--acc);color:#fff;font-weight:650;cursor:pointer}button:hover{filter:brightness(.94)}
form.row{display:flex;gap:8px;flex-wrap:wrap}form.inline{display:inline-flex;gap:4px;margin:2px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:9px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-size:.82rem}
.err{color:var(--bad);font-weight:650}
@media(max-width:600px){body{padding:14px 12px 32px}.card{padding:14px}form.inline{flex-wrap:wrap}}
</style>"""

def page(title, body):
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>{e(title)}</title>{CSS}</head>'
            f'<body><h1>{e(title)}</h1>{body}</body></html>')

def dashboard():
    path = os.path.join(HERE, "frontend", "dashboard.html")
    if not os.path.exists(path):
        path = os.path.join(HERE, "dashboard.html")
    with open(path, encoding="utf-8") as f:
        return f.read()

# ---------- web server ----------
class Handler(BaseHTTPRequestHandler):
    server_version = "press-server"
    sys_version = ""

    def send(self, code, body="", ctype="text/html; charset=utf-8", extra=()):
        data = body.encode()
        self.send_response(code)
        headers = [("Content-Type", ctype), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                   ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
                   ("Referrer-Policy", "same-origin"), ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
                   ("Content-Security-Policy", "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")]
        if SECURE:
            headers.append(("Strict-Transport-Security", "max-age=31536000; includeSubDomains"))
        for k, v in (*headers, *extra):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, where, extra=()):
        self.send(303, extra=(("Location", where), *extra))

    def cookie(self, value, age):
        return ("Set-Cookie", f"session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}"
                + ("; Secure" if SECURE else ""))

    def token(self):
        try:
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            return ""
        return c["session"].value if "session" in c else ""

    def user(self):
        t = self.token()
        if not t:
            return None
        s = db("GET", "app_sessions", {"token_hash": "eq." + sha(t), "expires": f"gt.{int(time.time())}"})
        if not s:
            return None
        u = db("GET", "app_users", {"id": f"eq.{s[0]['user_id']}", "disabled": "is.false"})
        return dict(u[0], csrf=s[0]["csrf"]) if u else None

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not 0 <= n <= MAX_BODY:
            raise ValueError("Request too large")
        return self.rfile.read(n).decode()

    def form(self):
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.body(), keep_blank_values=True).items()}

    def do_GET(self):    self.route("GET")
    def do_POST(self):   self.route("POST")
    def do_PUT(self):    self.route("PUT")

    def route(self, method):
        path = urllib.parse.urlparse(self.path).path
        try:
            self.handle_route(method, path)
        except ProfileRequestError as x:
            if path.startswith("/api/"):
                self.send(x.status, json.dumps({"error": x.code}), "application/json")
            else:
                self.send(x.status, page("Profile request", f"<p class='err'>{e(x.code)}</p><p><a href='/'>Back</a></p>"))
        except DBError as x:
            print(x, file=sys.stderr)
            if path.startswith("/api/"):
                self.send(502, '{"error":"database_unavailable"}', "application/json")
            else:
                self.send(502, page("Database problem", "<p>Could not reach the database. Check the server window.</p>"))
        except (ValueError, KeyError, RecursionError) as x:
            if path.startswith("/api/"):
                self.send(400, '{"error":"invalid_request"}', "application/json")
            else:
                self.send(400, page("Bad request", f"<p>{e(x)}</p><p><a href='/'>Back</a></p>"))

    def handle_route(self, method, path):
        if path == "/healthz" and method == "GET":
            return self.send(200, '{"status":"ok"}', "application/json")
        if path == "/login":
            return self.login(method)
        u = self.user()
        if not u:
            return self.send(401, '{"error":"sign in"}', "application/json") if path.startswith("/api/") else self.redirect("/login")
        f = {}
        if method == "POST":
            if path.startswith("/api/"):
                if not hmac.compare_digest(self.headers.get("X-CSRF", "").encode(), u["csrf"].encode()):
                    return self.send(403, '{"error":"csrf"}', "application/json")
            else:
                f = self.form()
                if not hmac.compare_digest(f.get("csrf", "").encode(), u["csrf"].encode()):
                    return self.send(403, page("Refused", "<p>Please reload the page and try again.</p>"))
        if path == "/logout" and method == "POST":
            db("DELETE", "app_sessions", {"token_hash": "eq." + sha(self.token())})
            return self.redirect("/login", (self.cookie("", 0),))
        if path == "/password":
            return self.password(u, f)
        if u["must_change"]:
            if path.startswith("/api/"):
                return self.send(403, '{"error":"password_change_required"}', "application/json")
            return self.redirect("/password")
        if path == "/" and method == "GET":
            return self.send(200, dashboard())
        if path == "/api/state" and method == "GET":
            state = db("GET", "app_state", {"id": "eq.1"})[0]
            data = state_for_role(state["data"], u["role"])
            request_query = {} if u["role"] == "admin" else {"requested_by": "eq." + u["username"]}
            requests = db("GET", "app_order_requests", request_query)
            requests.sort(key=lambda item: item.get("created_at", ""), reverse=True)
            if u["role"] == "admin":
                requests = [item for item in requests if item.get("status") == "pending"]
            profile_query = {} if u["role"] == "admin" else {"user_id": "eq." + u["id"]}
            profile_requests = db("GET", "app_profile_requests", profile_query)
            profile_requests.sort(key=lambda item: item.get("created_at", ""), reverse=True)
            if u["role"] == "admin":
                profile_requests = [item for item in profile_requests if item.get("status") == "pending"]
            return self.send(200, json.dumps({"version": state["version"], "data": data,
                                               "csrf": u["csrf"], "role": u["role"],
                                               "username": u["username"], "orderRequests": requests[:100],
                                               "profileRequests": [public_profile_request(item)
                                                                   for item in profile_requests[:100]]}),
                             "application/json")
        if path == "/api/state" and method == "PUT":
            return self.save_state(u)
        if path == "/api/profile" and method == "POST":
            payload = json.loads(self.body())
            if not isinstance(payload, dict):
                raise ProfileRequestError(400, "invalid_request")
            current_password = str(payload.get("currentPassword", ""))[:200]
            if not check_password(current_password, u["password_hash"]):
                raise ProfileRequestError(400, "current_password_invalid")
            changes = profile_changes(u, payload)
            if changes.get("username"):
                existing = db("GET", "app_users", {"username": "eq." + changes["username"]})
                if any(item["id"] != u["id"] for item in existing):
                    raise ProfileRequestError(409, "username_taken")
            if u["role"] != "admin":
                request = create_profile_request(u, changes)
                return self.send(201, json.dumps({"status": "pending", "request": request}),
                                 "application/json")
            if "password_hash" in changes:
                changes["must_change"] = False
            db("PATCH", "app_users", {"id": "eq." + u["id"]}, changes)
            if "password_hash" in changes:
                db("DELETE", "app_sessions", {
                    "user_id": "eq." + u["id"], "token_hash": "neq." + sha(self.token()),
                })
            audit(u["username"], "updated own profile")
            return self.send(200, json.dumps({"status": "updated", "username": changes.get("username", u["username"])}),
                             "application/json")
        if path.startswith("/api/profile-requests/") and method == "POST":
            if u["role"] != "admin":
                return self.send(403, '{"error":"admin_only"}', "application/json")
            payload = json.loads(self.body())
            if not isinstance(payload, dict):
                raise ProfileRequestError(400, "invalid_request")
            result = resolve_profile_request(path.rsplit("/", 1)[1], u["username"], payload.get("decision"))
            return self.send(200, json.dumps(result), "application/json")
        if path == "/api/order-requests" and method == "POST":
            if u["role"] != "staff":
                return self.send(403, '{"error":"staff_only"}', "application/json")
            try:
                payload = json.loads(self.body())
                result = create_order_request(u["username"], payload)
            except OrderRequestError as x:
                return self.send(x.status, json.dumps({"error": x.code}), "application/json")
            return self.send(201, json.dumps(result), "application/json")
        if path.startswith("/api/order-requests/") and method == "POST":
            if u["role"] != "admin":
                return self.send(403, '{"error":"admin_only"}', "application/json")
            request_id = path.rsplit("/", 1)[1]
            try:
                payload = json.loads(self.body())
                if not isinstance(payload, dict):
                    return self.send(400, '{"error":"invalid_request"}', "application/json")
                result = resolve_order_request(request_id, u["username"], payload.get("decision"))
            except OrderRequestError as x:
                return self.send(x.status, json.dumps({"error": x.code}), "application/json")
            return self.send(200, json.dumps(result), "application/json")
        if path == "/admin" or path.startswith("/admin/"):
            if u["role"] != "admin":
                return self.send(403, page("Refused", "<p>Administrators only.</p>"))
            if path == "/admin" and method == "GET":
                return self.admin(u)
            if path == "/admin/backup" and method == "GET":
                state = db("GET", "app_state", {"id": "eq.1"})[0]["data"]
                return self.send(200, json.dumps(state, indent=1), "application/json",
                                 (("Content-Disposition", 'attachment; filename="press-backup.json"'),))
            if method == "POST":
                return self.admin_action(u, path, f)
        if path.startswith("/api/"):
            return self.send(404, '{"error":"not_found"}', "application/json")
        self.send(404, page("Not found", "<p><a href='/'>Back</a></p>"))

    def login(self, method):
        msg = ""
        if method == "POST":
            f = self.form()
            name, pw = f.get("username", "").strip(), f.get("password", "")[:200]
            key = (name.lower(), self.client_address[0])
            with FAILS_LOCK:
                recent = [t for t in FAILS.get(key, []) if t > time.time() - 900]
                FAILS[key] = recent + [time.time()]      # counted before checking, cleared on success
            if len(recent) >= 5:
                msg = "Too many attempts. Wait 15 minutes."
            else:
                found = db("GET", "app_users", {"username": "eq." + name, "disabled": "is.false"})
                if found and check_password(pw, found[0]["password_hash"]):
                    FAILS.pop(key, None)
                    token = secrets.token_urlsafe(32)
                    db("DELETE", "app_sessions", {"expires": f"lt.{int(time.time())}"})
                    db("POST", "app_sessions", body={"token_hash": sha(token), "user_id": found[0]["id"],
                        "csrf": secrets.token_urlsafe(24), "expires": int(time.time()) + SESSION_SECONDS})
                    audit(name, "signed in")
                    return self.redirect("/", (self.cookie(token, SESSION_SECONDS),))
                msg = "Wrong username or password."
        self.send(200, page("Sign in", f'<div class="card"><p class="err">{msg}</p><form method="post" class="row">'
            '<input name="username" placeholder="Username" autocomplete="username" required>'
            '<input name="password" type="password" placeholder="Password" autocomplete="current-password" required>'
            '<button>Sign in</button></form></div>'))

    def password(self, u, f):
        if u["role"] != "admin":
            msg = "Password changes require admin approval."
            if f:
                if not check_password(f.get("old", "")[:200], u["password_hash"]):
                    msg = "Current password is wrong."
                else:
                    payload = {"newPassword": f.get("new", ""), "confirmPassword": f.get("again", "")}
                    try:
                        changes = profile_changes(u, payload)
                        create_profile_request(u, changes)
                        msg = "Request sent. An admin must approve it before your password changes."
                    except ProfileRequestError as x:
                        messages = {
                            "profile_request_pending": "You already have a profile request awaiting admin review.",
                            "invalid_password": "Use a password between 10 and 200 characters.",
                            "password_mismatch": "The new passwords do not match.",
                            "password_not_distinct": "Choose a password different from your current password, username and default password.",
                            "no_changes": "Enter a new password.",
                        }
                        msg = messages.get(x.code, "Could not submit the password request.")
            self.send(200, page("Request a password change",
                f'<div class="card"><p class="err">{e(msg)}</p><p>An admin must approve password changes for non-admin accounts.</p>'
                f'<form method="post" class="row"><input type="hidden" name="csrf" value="{e(u["csrf"])}">'
                '<input name="old" type="password" placeholder="Current password" autocomplete="current-password" required>'
                '<input name="new" type="password" placeholder="New password (10+)" minlength="10" autocomplete="new-password" required>'
                '<input name="again" type="password" placeholder="Confirm new password" autocomplete="new-password" required>'
                '<button>Request change</button></form></div>'))
            return
        msg = "Choose a new password before continuing." if u["must_change"] else ""
        if f:
            new = f.get("new", "")
            if not check_password(f.get("old", "")[:200], u["password_hash"]):
                msg = "Current password is wrong."
            elif not 10 <= len(new) <= 200 or new in (DEFAULT_LOGIN, f.get("old"), u["username"]):
                msg = "Use at least 10 characters, different from the old password, default and username."
            elif new != f.get("again"):
                msg = "The new passwords do not match."
            else:
                db("PATCH", "app_users", {"id": f"eq.{u['id']}"},
                   {"password_hash": hash_password(new), "must_change": False})
                db("DELETE", "app_sessions", {"user_id": f"eq.{u['id']}", "token_hash": "neq." + sha(self.token())})
                audit(u["username"], "changed own password")
                return self.redirect("/")
        self.send(200, page("Change password", f'<div class="card"><p class="err">{msg}</p><form method="post" class="row">'
            f'<input type="hidden" name="csrf" value="{u["csrf"]}">'
            '<input name="old" type="password" placeholder="Current password" required>'
            '<input name="new" type="password" placeholder="New password (10+)" minlength="10" required>'
            '<input name="again" type="password" placeholder="New password again" required>'
            '<button>Save</button></form></div>'))

    def save_state(self, u):
        if u["role"] == "viewer":
            return self.send(403, '{"error":"view only"}', "application/json")
        if not hmac.compare_digest(self.headers.get("X-CSRF", "").encode(), u["csrf"].encode()):
            return self.send(403, '{"error":"csrf"}', "application/json")
        req = json.loads(self.body())
        version = int(req["version"])
        if u["role"] == "admin":
            data = clean_state(req["data"])
        else:
            stored = db("GET", "app_state", {"id": "eq.1"})[0]["data"]
            try:
                data = state_for_save(req["data"], stored, u["role"])
            except OrderApprovalRequiredError:
                return self.send(403, '{"error":"order_approval_required"}', "application/json")
        # Updates only if nobody else saved since this page was loaded.
        done = db("PATCH", "app_state", {"id": "eq.1", "version": f"eq.{version}"},
                  {"version": version + 1, "data": data})
        if not done:
            return self.send(409, '{"error":"changed"}', "application/json")
        self.send(200, json.dumps({"version": version + 1}), "application/json")

    def admin(self, u, msg=""):
        csrf = f'<input type="hidden" name="csrf" value="{u["csrf"]}">'
        roles = lambda sel: "".join(f'<option{" selected" if r == sel else ""}>{r}</option>' for r in ("staff", "viewer", "admin"))
        rows = ""
        for x in db("GET", "app_users", {"order": "username"}):
            hid = csrf + f'<input type="hidden" name="id" value="{x["id"]}">'
            act = "(you)" if x["id"] == u["id"] else (
                f'<form class="inline" method="post" action="/admin/role">{hid}<select name="role">{roles(x["role"])}</select><button>Set role</button></form>'
                f'<form class="inline" method="post" action="/admin/reset">{hid}<input name="password" type="password" placeholder="Temporary password" minlength="10" required><button>Reset</button></form>'
                f'<form class="inline" method="post" action="/admin/toggle">{hid}<button>{"Enable" if x["disabled"] else "Disable"}</button></form>'
                f'<form class="inline" method="post" action="/admin/delete" onsubmit="return confirm(\'Delete this user?\')">{hid}<button>Delete</button></form>')
            rows += f'<tr><td>{e(x["username"])}</td><td>{x["role"]}{" (disabled)" if x["disabled"] else ""}</td><td>{act}</td></tr>'
        log = "".join(f'<tr><td>{e(a["at"][:19].replace("T", " "))} UTC</td><td>{e(a["who"])}</td><td>{e(a["action"])}</td></tr>'
                      for a in db("GET", "app_audit", {"order": "at.desc", "limit": 50}))
        self.send(200, page("Manage users",
            f'<p><a href="/">Back to dashboard</a></p><p class="err">{e(msg)}</p>'
            f'<div class="card"><h2>Add user</h2><form class="row" method="post" action="/admin/add">{csrf}'
            f'<input name="username" placeholder="Username" maxlength="60" required><input name="password" type="password" placeholder="Temporary password (10+)" minlength="10" required>'
            f'<select name="role">{roles("staff")}</select><button>Add</button></form></div>'
            f'<div class="card"><h2>Users</h2><table>{rows}</table></div>'
            f'<div class="card"><h2>Data</h2><p><a href="/admin/backup">Download backup</a></p>'
            f'<form method="post" action="/admin/import" onsubmit="return confirm(\'Replace ALL dashboard data?\')">{csrf}'
            f'<p>Restore a backup, or import data from your old dashboard (see README). This replaces everything.</p>'
            f'<textarea name="data" rows="5" style="width:100%" required></textarea><button>Import</button></form></div>'
            f'<div class="card"><h2>Recent activity</h2><table>{log}</table></div>'))

    def admin_action(self, u, path, f):
        if path == "/admin/add":
            name, pw = f.get("username", "").strip(), f.get("password", "")
            if not 1 <= len(name) <= 60 or not 10 <= len(pw) <= 200 or f.get("role") not in ("admin", "staff", "viewer"):
                return self.admin(u, "Enter a username, a role and a password of at least 10 characters.")
            if db("GET", "app_users", {"username": "eq." + name}):
                return self.admin(u, "That username already exists.")
            db("POST", "app_users", body={"username": name, "password_hash": hash_password(pw), "role": f["role"]})
            audit(u["username"], f"added user {name} ({f['role']})")
        elif path == "/admin/import":
            data = clean_state(json.loads(f.get("data", "")))
            version = db("GET", "app_state", {"id": "eq.1"})[0]["version"]
            db("PATCH", "app_state", {"id": "eq.1"}, {"version": version + 1, "data": data})
            audit(u["username"], "imported dashboard data")
        else:
            uid = f["id"]
            found = db("GET", "app_users", {"id": f"eq.{uid}"})
            if not found or uid == u["id"]:
                return self.admin(u, "You cannot do that to this account.")
            x, q = found[0], {"id": f"eq.{uid}"}
            if path == "/admin/role" and f.get("role") in ("admin", "staff", "viewer"):
                db("PATCH", "app_users", q, {"role": f["role"]})
                action = f"set {x['username']} to {f['role']}"
            elif path == "/admin/reset" and 10 <= len(f.get("password", "")) <= 200:
                db("PATCH", "app_users", q, {"password_hash": hash_password(f["password"]), "must_change": True})
                action = f"reset password of {x['username']}"
            elif path == "/admin/toggle":
                db("PATCH", "app_users", q, {"disabled": not x["disabled"]})
                action = f"{'enabled' if x['disabled'] else 'disabled'} {x['username']}"
            elif path == "/admin/delete":
                db("DELETE", "app_users", q)
                action = f"deleted {x['username']}"
            else:
                return self.admin(u, "Check the details and try again.")
            db("DELETE", "app_sessions", {"user_id": f"eq.{uid}"})
            audit(u["username"], action)
        self.redirect("/admin")

def main():
    try:
        init_firebase()
        ensure_state()
        ensure_admin(reset="reset-admin" in sys.argv)
    except DBError as x:
        sys.exit(f"{x}\nCheck the Firebase service-account credentials and Firestore database.")
    if "reset-admin" in sys.argv:
        return print("Default admin login restored.")
    print(f"Running at http://{'localhost' if HOST == '127.0.0.1' else HOST}:{PORT}  (Ctrl+C to stop)")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()

if __name__ == "__main__":
    main()
