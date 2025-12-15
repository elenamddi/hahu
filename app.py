import os
import json
from functools import wraps
from dotenv import load_dotenv
from flask import Flask, request, jsonify, send_from_directory, Response
from werkzeug.security import generate_password_hash
import firebase_admin
from firebase_admin import credentials, firestore

load_dotenv()

# FIREBASE_KEY is stored as a JSON string in .env
FIREBASE_KEY = os.environ.get("FIREBASE_KEY")
if not FIREBASE_KEY:
    raise RuntimeError("FIREBASE_KEY not found in environment (.env)")

if FIREBASE_KEY.startswith("'") and FIREBASE_KEY.endswith("'"):
    FIREBASE_KEY = FIREBASE_KEY[1:-1]

key_dict = json.loads(FIREBASE_KEY)

# Admin credentials
ADMIN_USER = os.environ.get("ADMIN_USER", "")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "")

# Trim surrounding quotes if any
def strip_quotes(s):
    if not s:
        return s
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    return s

ADMIN_USER = strip_quotes(ADMIN_USER)
ADMIN_PASS = strip_quotes(ADMIN_PASS)

if not ADMIN_USER or not ADMIN_PASS:
    raise RuntimeError("ADMIN_USER and ADMIN_PASS must be set in .env")

# Initialize Firebase
if not firebase_admin._apps:
    cred = credentials.Certificate(key_dict)
    firebase_admin.initialize_app(cred)

db = firestore.client()

app = Flask(__name__, static_folder=".", static_url_path="")

def authenticate_response():
    return Response('Unauthorized', 401, {'WWW-Authenticate': 'Basic realm="Login Required"'})

def check_auth(username, password):
    return username == ADMIN_USER and password == ADMIN_PASS

def requires_auth(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not check_auth(auth.username, auth.password):
            return authenticate_response()
        return f(*args, **kwargs)
    return decorated

@app.route("/", methods=["GET"])
def index():
    return send_from_directory(".", "index.html")

@app.route("/register", methods=["POST"])
def register():
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form.to_dict()

    email_or_phone = (data.get("email_or_phone") or "").strip()
    password = (data.get("password") or "").strip()

    if not email_or_phone or not password:
        return jsonify({"error": "Both 'email_or_phone' and 'password' are required."}), 400

    kind = "email" if "@" in email_or_phone else "phone"
    password_hash = generate_password_hash(password, method="pbkdf2:sha256", salt_length=8)

    # Store both hashed password and plain password (plain will be returned to admin table)
    doc = {
        "identifier": email_or_phone,
        "kind": kind,
        "password_hash": password_hash,
        "password_plain": password,
        "created_at": firestore.SERVER_TIMESTAMP,
    }

    try:
        _, ref = db.collection("accounts").add(doc)
        return jsonify({"success": True, "doc_id": ref.id}), 201
    except Exception as e:
        return jsonify({"error": "Failed to write to Firestore", "details": str(e)}), 500

@app.route("/accounts", methods=["GET"])
@requires_auth
def accounts_page():
    return send_from_directory(".", "accounts.html")

def serialize_value(v):
    try:
        # Firestore Timestamp has to_datetime()
        if hasattr(v, "to_datetime"):
            return v.to_datetime().isoformat()
        if hasattr(v, "isoformat"):
            return v.isoformat()
    except Exception:
        pass
    return str(v)

@app.route("/api/accounts", methods=["GET"])
@requires_auth
def api_accounts():
    try:
        docs = db.collection("accounts").stream()
        items = []
        for d in docs:
            data = d.to_dict() or {}
            # Keep password_plain in admin API response (user requested plain password visible)
            # Still exclude the hashed password from the public response if you want, but admin receives both
            pwd_plain = data.get("password_plain")
            # Convert created_at to serializable value
            if "created_at" in data:
                data["created_at"] = serialize_value(data["created_at"])
            items.append({
                "id": d.id,
                "identifier": data.get("identifier"),
                "kind": data.get("kind"),
                "created_at": data.get("created_at"),
                "password_plain": pwd_plain
            })
        return jsonify({"accounts": items}), 200
    except Exception as e:
        return jsonify({"error": "Failed to read from Firestore", "details": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)