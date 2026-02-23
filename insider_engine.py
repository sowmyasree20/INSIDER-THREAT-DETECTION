import re
import string
import pandas as pd
from collections import defaultdict

# ── Configuration constants ────────────────────────────────────────────────────
AFTER_HOURS_START     = 23          # 11 PM
TRUSTED_IP_PREFIX     = "192.168."
LARGE_FILE_MB         = 500
INTERNAL_EMAIL_DOMAIN = "@bankxyz.com"

# Risk weights
WEIGHT_AFTER_HOURS_LOGIN     = 20
WEIGHT_UNKNOWN_IP            = 25
WEIGHT_LARGE_DOWNLOAD        = 30
WEIGHT_AFTER_HOURS_DOWNLOAD  = 15   # extra penalty stacked on large download
WEIGHT_EXTERNAL_EMAIL        = 20
WEIGHT_SUSPICIOUS_CONTENT    = 25   # NLP rule weight

# ── NEW Rule weights ───────────────────────────────────────────────────────────
WEIGHT_MULTI_IP_LOGIN        = 30   # Rule 6 — Multiple IPs in same session window
WEIGHT_SENSITIVE_FILENAME    = 25   # Rule 7 — Sensitive filename pattern
WEIGHT_LOGIN_FREQUENCY       = 20   # Rule 8 — Abnormal login frequency
WEIGHT_COMPETITOR_EMAIL      = 35   # Rule 9 — Email sent to known competitor domain

# ── NLP configuration ──────────────────────────────────────────────────────────
SUSPICIOUS_KEYWORDS = [
    "confidential", "password", "client data", "transfer",
    "resign", "backup", "private", "urgent", "secret",
    "leak", "credentials", "classified",
]

# ── New Rule configuration ─────────────────────────────────────────────────────
# Rule 7: Sensitive file name patterns (regex-based)
SENSITIVE_FILE_PATTERNS = [
    r"customer[_\-\s]?data",
    r"backup[_\-\s]?(full|all|complete|db|database)?",
    r"audit[_\-\s]?log",
    r"password[s]?",
    r"credential[s]?",
    r"client[_\-\s]?(list|data|records)?",
    r"salary|payroll",
    r"secret|classified|confidential",
    r"export[_\-\s]?(all|full|data)?",
    r"dump[_\-\s]?(db|database|full)?",
]

# Rule 8: Flag employees with more logins per day than this threshold
LOGIN_FREQUENCY_THRESHOLD = 3   # >3 logins in a single day is suspicious

# Rule 9: Known competitor / high-risk external domains
COMPETITOR_DOMAINS = [
    "fintech.io", "competebank.com", "rivalfinance.net",
    "finservices.co", "altcapital.com",
]

RISK_CAP = 100


# ── Original Rule Functions ────────────────────────────────────────────────────

def check_after_hours_login(login_df):
    """Rule 1 - login at or after 11 PM."""
    alerts = []
    for _, row in login_df.iterrows():
        try:
            hour = pd.to_datetime(row["timestamp"]).hour
        except Exception:
            continue
        if hour >= AFTER_HOURS_START:
            alerts.append({
                "employee_id":   row["employee_id"],
                "employee_name": row.get("employee_name", "Unknown"),
                "rule":          "After-Hours Login",
                "reason":        f"Login detected at hour {hour:02d}:00 (>= 23:00)",
                "weight":        WEIGHT_AFTER_HOURS_LOGIN,
                "timestamp":     str(row["timestamp"]),
                "category":      "login",
            })
    return alerts


def check_unknown_ip(login_df):
    """Rule 2 - login from an IP outside the trusted subnet."""
    alerts = []
    for _, row in login_df.iterrows():
        ip = str(row.get("ip_address", ""))
        if not ip.startswith(TRUSTED_IP_PREFIX):
            alerts.append({
                "employee_id":   row["employee_id"],
                "employee_name": row.get("employee_name", "Unknown"),
                "rule":          "Unknown IP Login",
                "reason":        f"Login from untrusted IP: {ip}",
                "weight":        WEIGHT_UNKNOWN_IP,
                "timestamp":     str(row["timestamp"]),
                "category":      "login",
            })
    return alerts


def check_large_file_download(file_df):
    """Rule 3 - file download exceeding 500 MB (with optional after-hours penalty)."""
    alerts = []
    for _, row in file_df.iterrows():
        size_mb = float(row.get("file_size_mb", 0))
        if size_mb > LARGE_FILE_MB:
            try:
                hour = pd.to_datetime(row["timestamp"]).hour
            except Exception:
                hour = 0

            weight = WEIGHT_LARGE_DOWNLOAD
            reason = f"Downloaded {size_mb} MB (limit: {LARGE_FILE_MB} MB)"

            if hour >= AFTER_HOURS_START:
                weight += WEIGHT_AFTER_HOURS_DOWNLOAD
                reason += f"; occurred after hours (hour {hour:02d}:00)"

            alerts.append({
                "employee_id":   row["employee_id"],
                "employee_name": row.get("employee_name", "Unknown"),
                "rule":          "Large File Download",
                "reason":        reason,
                "weight":        weight,
                "timestamp":     str(row["timestamp"]),
                "category":      "file",
            })
    return alerts


def check_external_email(email_df):
    """Rule 4 - email sent to an external (non-bank) domain."""
    alerts = []
    for _, row in email_df.iterrows():
        recipient = str(row.get("recipient_email", ""))
        if not recipient.endswith(INTERNAL_EMAIL_DOMAIN):
            alerts.append({
                "employee_id":   row["employee_id"],
                "employee_name": row.get("employee_name", "Unknown"),
                "rule":          "External Email Sent",
                "reason":        f"Email sent to external address: {recipient}",
                "weight":        WEIGHT_EXTERNAL_EMAIL,
                "timestamp":     str(row["timestamp"]),
                "category":      "email",
            })
    return alerts


# ── NLP Rule ───────────────────────────────────────────────────────────────────

def _nlp_preprocess(text):
    text = text.lower()
    text = text.translate(str.maketrans("", "", string.punctuation))
    text = re.sub(r"\s+", " ", text).strip()
    tokens = text.split()
    return text, tokens


def _find_keywords(cleaned_text, tokens):
    matched = []
    for kw in SUSPICIOUS_KEYWORDS:
        if " " in kw:
            if kw in cleaned_text:
                matched.append(kw)
        else:
            if kw in tokens:
                matched.append(kw)
    return matched


def check_suspicious_email_content(email_df):
    """Rule 5 (NLP) - Detect suspicious keywords in email subject / body."""
    alerts = []
    for _, row in email_df.iterrows():
        subject = str(row.get("subject", ""))
        body    = str(row.get("body", ""))
        combined = f"{subject} {body}".strip()

        if not combined:
            continue

        cleaned, tokens = _nlp_preprocess(combined)
        matched_keywords = _find_keywords(cleaned, tokens)

        if matched_keywords:
            kw_display = ", ".join(f'"{k}"' for k in matched_keywords)
            alerts.append({
                "employee_id":   row["employee_id"],
                "employee_name": row.get("employee_name", "Unknown"),
                "rule":          "Suspicious Email Content (NLP)",
                "reason":        (
                    f"Suspicious keyword(s) detected in email subject: {kw_display}. "
                    f"Subject analysed: \"{subject}\""
                ),
                "weight":        WEIGHT_SUSPICIOUS_CONTENT,
                "timestamp":     str(row["timestamp"]),
                "category":      "email",
            })
    return alerts


# ── NEW Rule Functions ─────────────────────────────────────────────────────────

def check_multi_ip_login(login_df):
    """
    Rule 6 - Multiple distinct IPs used by same employee on the same calendar day.
    Signals potential account sharing, credential theft, or impossible travel.
    """
    alerts = []
    login_df = login_df.copy()
    try:
        login_df["_dt"] = pd.to_datetime(login_df["timestamp"])
        login_df["_date"] = login_df["_dt"].dt.date
    except Exception:
        return alerts

    grouped = login_df.groupby(["employee_id", "employee_name", "_date"])

    for (emp_id, emp_name, date), group in grouped:
        ips = group["ip_address"].astype(str).unique().tolist()
        if len(ips) >= 2:
            alerts.append({
                "employee_id":   emp_id,
                "employee_name": emp_name,
                "rule":          "Multi-IP Login (Impossible Travel / Credential Theft)",
                "reason":        (
                    f"Logged in from {len(ips)} different IPs on {date}: "
                    + ", ".join(ips)
                    + " — potential credential theft or impossible travel."
                ),
                "weight":        WEIGHT_MULTI_IP_LOGIN,
                "timestamp":     str(date),
                "category":      "login",
            })
    return alerts


def check_sensitive_filename(file_df):
    """
    Rule 7 - File access or download with a sensitive / suspicious filename pattern.
    Uses regex matching against a curated list of high-risk file name patterns.
    """
    alerts = []
    compiled_patterns = [re.compile(p, re.IGNORECASE) for p in SENSITIVE_FILE_PATTERNS]

    for _, row in file_df.iterrows():
        filename = str(row.get("file_name", ""))
        matched_pattern = None
        for pattern in compiled_patterns:
            if pattern.search(filename):
                matched_pattern = pattern.pattern
                break

        if matched_pattern:
            size_mb = float(row.get("file_size_mb", 0))
            alerts.append({
                "employee_id":   row["employee_id"],
                "employee_name": row.get("employee_name", "Unknown"),
                "rule":          "Sensitive File Access (Pattern Match)",
                "reason":        (
                    f"Accessed sensitive file \"{filename}\" ({size_mb} MB). "
                    f"Matched high-risk pattern. Potential data exfiltration."
                ),
                "weight":        WEIGHT_SENSITIVE_FILENAME,
                "timestamp":     str(row["timestamp"]),
                "category":      "file",
            })
    return alerts


def check_login_frequency(login_df):
    """
    Rule 8 - Abnormal login frequency: more than LOGIN_FREQUENCY_THRESHOLD
    logins in a single day suggests scripted access or recon activity.
    """
    alerts = []
    login_df = login_df.copy()
    try:
        login_df["_dt"]   = pd.to_datetime(login_df["timestamp"])
        login_df["_date"] = login_df["_dt"].dt.date
    except Exception:
        return alerts

    freq = (
        login_df.groupby(["employee_id", "employee_name", "_date"])
        .size()
        .reset_index(name="login_count")
    )

    for _, row in freq.iterrows():
        if row["login_count"] > LOGIN_FREQUENCY_THRESHOLD:
            alerts.append({
                "employee_id":   row["employee_id"],
                "employee_name": row["employee_name"],
                "rule":          "High Login Frequency (Possible Automated Access)",
                "reason":        (
                    f"Logged in {row['login_count']} times on {row['_date']} "
                    f"(threshold: {LOGIN_FREQUENCY_THRESHOLD}). "
                    "May indicate scripted access, brute-force, or recon activity."
                ),
                "weight":        WEIGHT_LOGIN_FREQUENCY,
                "timestamp":     str(row["_date"]),
                "category":      "login",
            })
    return alerts


def check_competitor_email(email_df):
    """
    Rule 9 - Email sent to a known competitor or high-risk external domain.
    Higher severity than generic external email (Rule 4) due to targeted risk.
    """
    alerts = []
    for _, row in email_df.iterrows():
        recipient = str(row.get("recipient_email", ""))
        matched_domain = None
        for domain in COMPETITOR_DOMAINS:
            if recipient.lower().endswith(f"@{domain}") or recipient.lower().endswith(domain):
                matched_domain = domain
                break

        if matched_domain:
            alerts.append({
                "employee_id":   row["employee_id"],
                "employee_name": row.get("employee_name", "Unknown"),
                "rule":          "Competitor / High-Risk Domain Email",
                "reason":        (
                    f"Email sent to known competitor/high-risk domain: {recipient} "
                    f"(flagged domain: {matched_domain}). Potential data exfiltration to competitor."
                ),
                "weight":        WEIGHT_COMPETITOR_EMAIL,
                "timestamp":     str(row["timestamp"]),
                "category":      "email",
            })
    return alerts


# ── Orchestrator ───────────────────────────────────────────────────────────────

def run_detection(data_folder="data"):
    login_df = pd.read_csv(f"{data_folder}/login_logs.csv")
    file_df  = pd.read_csv(f"{data_folder}/file_access_logs.csv")
    email_df = pd.read_csv(f"{data_folder}/email_logs.csv")

    all_alerts = []
    all_alerts.extend(check_after_hours_login(login_df))        # Rule 1
    all_alerts.extend(check_unknown_ip(login_df))               # Rule 2
    all_alerts.extend(check_large_file_download(file_df))       # Rule 3
    all_alerts.extend(check_external_email(email_df))           # Rule 4
    all_alerts.extend(check_suspicious_email_content(email_df)) # Rule 5 — NLP
    all_alerts.extend(check_multi_ip_login(login_df))           # Rule 6 — NEW
    all_alerts.extend(check_sensitive_filename(file_df))        # Rule 7 — NEW
    all_alerts.extend(check_login_frequency(login_df))          # Rule 8 — NEW
    all_alerts.extend(check_competitor_email(email_df))         # Rule 9 — NEW

    if not all_alerts:
        return [], []

    alerts_df = pd.DataFrame(all_alerts)

    # Aggregate risk scores per employee
    score_df = (
        alerts_df.groupby(["employee_id", "employee_name"])["weight"]
        .sum()
        .reset_index()
        .rename(columns={"weight": "risk_score"})
    )
    score_df["risk_score"] = score_df["risk_score"].clip(upper=RISK_CAP)

    def risk_level(score):
        if score <= 30:
            return "LOW"
        elif score <= 60:
            return "MEDIUM"
        return "HIGH"

    score_df["risk_level"] = score_df["risk_score"].apply(risk_level)
    score_df = score_df.sort_values("risk_score", ascending=False).reset_index(drop=True)

    # ── Category breakdown per employee ────────────────────────────────────────
    cat_pivot = (
        alerts_df.groupby(["employee_id", "category"])["weight"]
        .sum()
        .unstack(fill_value=0)
        .reset_index()
    )
    for col in ["login", "file", "email"]:
        if col not in cat_pivot.columns:
            cat_pivot[col] = 0

    score_df = score_df.merge(
        cat_pivot[["employee_id", "login", "file", "email"]],
        on="employee_id", how="left"
    ).fillna(0)
    score_df[["login", "file", "email"]] = score_df[["login", "file", "email"]].astype(int)

    # ── Alert count per employee ───────────────────────────────────────────────
    alert_counts = alerts_df.groupby("employee_id").size().reset_index(name="alert_count")
    score_df = score_df.merge(alert_counts, on="employee_id", how="left").fillna(0)
    score_df["alert_count"] = score_df["alert_count"].astype(int)

    return score_df.to_dict("records"), alerts_df.to_dict("records")


# ── Summary helpers ────────────────────────────────────────────────────────────

def get_rule_summary(data_folder="data"):
    """Returns count of alerts triggered per rule across all employees."""
    _, all_alerts = run_detection(data_folder)
    if not all_alerts:
        return {}
    df = pd.DataFrame(all_alerts)
    return df.groupby("rule").size().to_dict()


def get_category_summary(data_folder="data"):
    """Returns total risk weight contributed per category."""
    _, all_alerts = run_detection(data_folder)
    if not all_alerts:
        return {}
    df = pd.DataFrame(all_alerts)
    return df.groupby("category")["weight"].sum().to_dict()
