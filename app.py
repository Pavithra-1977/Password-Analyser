"""
Password Analyzer — Flask Web Server
======================================
REST API + Web UI for the password analysis tool.
"""

import uuid
from flask import Flask, request, jsonify, render_template, session

from analyzer import analyze
from generator import suggest_alternatives, generate_strong, generate_passphrase, strengthen_password
from database import save_password, check_reuse, get_history, log_analysis, get_stats, delete_history

app = Flask(__name__)
app.secret_key = "pa$$w0rd-analyzer-secret-change-in-prod"


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _get_session_id() -> str:
    if "sid" not in session:
        session["sid"] = str(uuid.uuid4())
    return session["sid"]


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Analyze a password and return full report."""
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "No password provided"}), 400

    result = analyze(password)
    sid = _get_session_id()

    # Log analysis (no raw password stored)
    try:
        log_analysis(
            session_id=sid,
            score=result["score"],
            grade=result["grade"],
            entropy=result["entropy"],
            length=result["length"],
            is_common=result["is_common"],
            issues=result["issues"],
        )
    except Exception:
        pass  # Don't fail API if logging fails

    return jsonify(result)


@app.route("/api/generate", methods=["POST"])
def api_generate():
    """Generate password suggestions."""
    data = request.get_json(silent=True) or {}
    count  = min(int(data.get("count", 5)), 10)
    original = data.get("original", "")
    suggestions = suggest_alternatives(original=original, count=count)

    # Enrich with analysis scores
    for s in suggestions:
        a = analyze(s["password"])
        s["score"] = a["score"]
        s["grade"] = a["grade"]
        s["entropy"] = a["entropy"]
        s["crack_times"] = a["crack_times"]

    return jsonify({"suggestions": suggestions})


@app.route("/api/strengthen", methods=["POST"])
def api_strengthen():
    """Return a strengthened version of a given password."""
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    strengthened = strengthen_password(password)
    result = analyze(strengthened)
    result["password"] = strengthened
    return jsonify(result)


@app.route("/api/history/save", methods=["POST"])
def api_history_save():
    """Save a password to user history (hashed)."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    score    = data.get("score", 0)
    grade    = data.get("grade", "F")
    notes    = data.get("notes", "")

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    result = save_password(username, password, score, grade, notes)
    return jsonify(result)


@app.route("/api/history/check", methods=["POST"])
def api_history_check():
    """Check if password was previously used."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    reused = check_reuse(username, password)
    return jsonify({"reused": reused})


@app.route("/api/history/<username>", methods=["GET"])
def api_history_get(username: str):
    """Get password history metadata for a user."""
    limit = int(request.args.get("limit", 20))
    history = get_history(username, limit=limit)
    return jsonify({"history": history, "count": len(history)})


@app.route("/api/history/<username>", methods=["DELETE"])
def api_history_delete(username: str):
    """Delete all history for a user."""
    deleted = delete_history(username)
    return jsonify({"deleted": deleted})


@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Global usage statistics."""
    stats = get_stats()
    return jsonify(stats)


@app.route("/api/quick-generate", methods=["GET"])
def api_quick_generate():
    """Quick endpoint to generate one strong password."""
    length = int(request.args.get("length", 16))
    type_  = request.args.get("type", "random")

    if type_ == "passphrase":
        pwd = generate_passphrase(num_words=4)
    else:
        pwd = generate_strong(length=max(8, min(64, length)))

    result = analyze(pwd)
    result["password"] = pwd
    return jsonify(result)


# ─── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "="*55)
    print("  🔐 Password Analyzer — Web UI")
    print("  Open: http://127.0.0.1:5000")
    print("="*55 + "\n")
    app.run(debug=True, host="0.0.0.0", port=5000)
