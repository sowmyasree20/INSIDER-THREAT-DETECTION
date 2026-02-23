import io
import csv
import json
import uuid
from datetime import datetime
from functools import wraps
from flask import (Flask, render_template, abort, jsonify, Response,
                   request, redirect, url_for, session, flash)
from insider_engine import run_detection, get_rule_summary, get_category_summary

app = Flask(__name__)
app.secret_key = "itds-super-secret-key-change-in-production"

DATA_FOLDER = "data"

# ── In-memory stores (use a DB in production) ─────────────────────────────────
AUDIT_LOG    = []   # list of audit event dicts
NOTES_STORE  = {}   # { employee_id: [ {id, analyst, role, timestamp, severity, body} ] }

# ── Demo user accounts ─────────────────────────────────────────────────────────
USERS = {
    "admin":   {"password": "admin123",   "role": "admin"},
    "analyst": {"password": "analyst123", "role": "analyst"},
    "viewer":  {"password": "viewer123",  "role": "viewer"},
}


# ── Helpers ───────────────────────────────────────────────────────────────────
def log_action(action, details=""):
    AUDIT_LOG.append({
        "id":        str(uuid.uuid4()),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "analyst":   session.get("username", "unknown"),
        "role":      session.get("role", "—"),
        "action":    action,
        "details":   details,
        "ip":        request.remote_addr,
    })


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def require_role(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get("role") not in roles:
                flash("Access denied: insufficient permissions.", "error")
                return redirect(url_for("dashboard"))
            return f(*args, **kwargs)
        return decorated
    return decorator


def get_data():
    scores, alerts = run_detection(DATA_FOLDER)
    return scores, alerts


# ── Auth Routes ────────────────────────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    if "username" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = USERS.get(username)

        if user and user["password"] == password:
            session["username"] = username
            session["role"]     = user["role"]
            log_action("LOGIN", f"Analyst '{username}' logged in successfully.")
            flash(f"Welcome back, {username}!", "success")
            return redirect(url_for("dashboard"))
        else:
            log_action("FAILED_LOGIN", f"Failed login attempt for username: '{username}'.")
            flash("Invalid credentials. Please try again.", "error")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    log_action("LOGOUT", f"Analyst '{session['username']}' logged out.")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ── Dashboard ──────────────────────────────────────────────────────────────────
@app.route("/")
@login_required
def dashboard():
    scores, all_alerts = get_data()
    log_action("VIEW_DASHBOARD", "Viewed main risk dashboard.")

    summary = {
        "total":        len(scores),
        "high":         sum(1 for e in scores if e["risk_level"] == "HIGH"),
        "medium":       sum(1 for e in scores if e["risk_level"] == "MEDIUM"),
        "low":          sum(1 for e in scores if e["risk_level"] == "LOW"),
        "total_alerts": len(all_alerts),
    }

    chart_labels = [e["employee_name"] for e in scores]
    chart_scores = [e["risk_score"]    for e in scores]
    chart_colors = [
        "#dc2626" if e["risk_level"] == "HIGH"   else
        "#d97706" if e["risk_level"] == "MEDIUM" else
        "#059669"
        for e in scores
    ]

    rule_summary     = get_rule_summary(DATA_FOLDER)
    category_summary = get_category_summary(DATA_FOLDER)

    return render_template(
        "index.html",
        employees=scores,
        summary=summary,
        chart_labels=chart_labels,
        chart_scores=chart_scores,
        chart_colors=chart_colors,
        rule_summary=rule_summary,
        category_summary=category_summary,
    )


# ── Alert Details Page ─────────────────────────────────────────────────────────
@app.route("/alerts/<employee_id>")
@login_required
def alerts(employee_id):
    scores, all_alerts = get_data()

    employee_name = "Unknown"
    employee_risk = {}
    for emp in scores:
        if str(emp["employee_id"]) == str(employee_id):
            employee_name = emp["employee_name"]
            employee_risk = emp
            break

    emp_alerts = [a for a in all_alerts if str(a["employee_id"]) == str(employee_id)]

    if not emp_alerts and not any(str(e["employee_id"]) == str(employee_id) for e in scores):
        abort(404)

    log_action("VIEW_EMPLOYEE", f"Viewed alert details for employee ID {employee_id} ({employee_name}).")

    categories = {"login": 0, "file": 0, "email": 0}
    for a in emp_alerts:
        cat = a.get("category", "other")
        if cat in categories:
            categories[cat] += a.get("weight", 0)

    emp_alerts_sorted = sorted(emp_alerts, key=lambda x: x.get("weight", 0), reverse=True)

    return render_template(
        "alerts.html",
        employee_id=employee_id,
        employee_name=employee_name,
        employee_risk=employee_risk,
        alerts=emp_alerts_sorted,
        categories=categories,
    )


# ── Investigation Notes ────────────────────────────────────────────────────────
@app.route("/notes/<employee_id>")
@login_required
def view_notes(employee_id):
    scores, _ = get_data()

    employee_name = "Unknown"
    employee_risk = {}
    for emp in scores:
        if str(emp["employee_id"]) == str(employee_id):
            employee_name = emp["employee_name"]
            employee_risk = emp
            break

    notes = NOTES_STORE.get(str(employee_id), [])
    log_action("VIEW_NOTES", f"Viewed investigation notes for employee {employee_id} ({employee_name}).")

    return render_template(
        "notes.html",
        employee_id=employee_id,
        employee_name=employee_name,
        employee_risk=employee_risk,
        notes=notes,
    )


@app.route("/notes/<employee_id>/add", methods=["POST"])
@login_required
@require_role("admin", "analyst")
def add_note(employee_id):
    severity = request.form.get("severity", "info")
    body     = request.form.get("body", "").strip()

    if not body:
        flash("Note body cannot be empty.", "error")
        return redirect(url_for("view_notes", employee_id=employee_id))

    note = {
        "id":        str(uuid.uuid4()),
        "analyst":   session["username"],
        "role":      session["role"],
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "severity":  severity,
        "body":      body,
    }

    eid = str(employee_id)
    if eid not in NOTES_STORE:
        NOTES_STORE[eid] = []
    NOTES_STORE[eid].append(note)

    log_action("ADD_NOTE", f"Added {severity.upper()} note for employee {employee_id}.")
    flash("Note added successfully.", "success")
    return redirect(url_for("view_notes", employee_id=employee_id))


@app.route("/notes/<employee_id>/delete/<note_id>", methods=["POST"])
@login_required
@require_role("admin", "analyst")
def delete_note(employee_id, note_id):
    eid = str(employee_id)
    if eid in NOTES_STORE:
        NOTES_STORE[eid] = [n for n in NOTES_STORE[eid] if n["id"] != note_id]
        log_action("DELETE_NOTE", f"Deleted note {note_id} for employee {employee_id}.")
        flash("Note deleted.", "success")
    return redirect(url_for("view_notes", employee_id=employee_id))


# ── Audit Log Page ─────────────────────────────────────────────────────────────
@app.route("/audit")
@login_required
@require_role("admin", "analyst")
def audit_log():
    log_action("VIEW_AUDIT_LOG", "Viewed analyst audit log.")
    return render_template("audit_log.html", logs=AUDIT_LOG)


# ── API: Clear audit log (admin only) ─────────────────────────────────────────
@app.route("/api/audit/clear", methods=["POST"])
@login_required
@require_role("admin")
def api_clear_audit():
    AUDIT_LOG.clear()
    return jsonify({"ok": True})


# ── API: JSON summary ──────────────────────────────────────────────────────────
@app.route("/api/summary")
@login_required
def api_summary():
    scores, all_alerts = get_data()
    rule_summary     = get_rule_summary(DATA_FOLDER)
    category_summary = get_category_summary(DATA_FOLDER)

    return jsonify({
        "total_employees":    len(scores),
        "high_risk":          sum(1 for e in scores if e["risk_level"] == "HIGH"),
        "medium_risk":        sum(1 for e in scores if e["risk_level"] == "MEDIUM"),
        "low_risk":           sum(1 for e in scores if e["risk_level"] == "LOW"),
        "total_alerts":       len(all_alerts),
        "rule_breakdown":     rule_summary,
        "category_breakdown": category_summary,
        "employees":          scores,
    })


# ── API: Export risk scores as CSV ─────────────────────────────────────────────
@app.route("/api/export/scores")
@login_required
def export_scores():
    scores, _ = get_data()
    log_action("EXPORT_SCORES", "Exported risk scores CSV.")
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=[
        "employee_id", "employee_name", "risk_score", "risk_level",
        "alert_count", "login", "file", "email"
    ])
    writer.writeheader()
    for row in scores:
        writer.writerow({
            "employee_id":   row.get("employee_id", ""),
            "employee_name": row.get("employee_name", ""),
            "risk_score":    row.get("risk_score", 0),
            "risk_level":    row.get("risk_level", ""),
            "alert_count":   row.get("alert_count", 0),
            "login":         row.get("login", 0),
            "file":          row.get("file", 0),
            "email":         row.get("email", 0),
        })
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=risk_scores.csv"},
    )


# ── API: Export all alerts as CSV ──────────────────────────────────────────────
@app.route("/api/export/alerts")
@login_required
def export_alerts():
    _, all_alerts = get_data()
    log_action("EXPORT_ALERTS", "Exported all alerts CSV.")
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=[
        "employee_id", "employee_name", "rule", "category",
        "weight", "reason", "timestamp"
    ])
    writer.writeheader()
    for row in all_alerts:
        writer.writerow({
            "employee_id":   row.get("employee_id", ""),
            "employee_name": row.get("employee_name", ""),
            "rule":          row.get("rule", ""),
            "category":      row.get("category", ""),
            "weight":        row.get("weight", 0),
            "reason":        row.get("reason", ""),
            "timestamp":     row.get("timestamp", ""),
        })
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=all_alerts.csv"},
    )


# ── API: Employee-specific alerts as JSON ──────────────────────────────────────
@app.route("/api/alerts/<employee_id>")
@login_required
def api_employee_alerts(employee_id):
    scores, all_alerts = get_data()
    emp_info = next((e for e in scores if str(e["employee_id"]) == str(employee_id)), None)
    if not emp_info:
        return jsonify({"error": "Employee not found"}), 404

    emp_alerts = [a for a in all_alerts if str(a["employee_id"]) == str(employee_id)]
    return jsonify({
        "employee":    emp_info,
        "alerts":      emp_alerts,
        "alert_count": len(emp_alerts),
    })


# ── API: Notes for employee ────────────────────────────────────────────────────
@app.route("/api/notes/<employee_id>")
@login_required
def api_notes(employee_id):
    return jsonify({"notes": NOTES_STORE.get(str(employee_id), [])})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
