import socket
import ssl
import requests
import whois
import joblib
import pandas as pd
import tldextract

from urllib.parse import urlparse
from datetime import datetime

from feature_extractor import (
    extract_features,
    URL_SHORTENERS
)


# -----------------------------------
# Load ML model
# -----------------------------------
model = joblib.load("model.pkl")
feature_columns = joblib.load("feature_columns.pkl")


# -----------------------------------
# Helpers
# -----------------------------------
def normalize_url(url):

    url = str(url).strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


def get_domain(url):

    ext = tldextract.extract(url)

    return ext.registered_domain


def domain_resolves(domain):

    try:
        socket.gethostbyname(domain)
        return True

    except:
        return False


def has_ssl(domain):

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (domain, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=domain
            ):
                return True

    except:

        return False


def get_domain_age(domain):

    try:

        info = whois.whois(domain)

        created = info.creation_date

        if isinstance(created, list):
            created = created[0]

        if not created:
            return None

        age = (
            datetime.now() - created
        ).days

        return age

    except:

        return None


def get_redirects(url):

    try:

        r = requests.get(
            url,
            timeout=6,
            allow_redirects=True
        )

        return len(r.history)

    except:

        return 0


def ml_risk_score(url):

    try:

        features = extract_features(url)

        df = pd.DataFrame([features])

        for col in feature_columns:
            if col not in df.columns:
                df[col] = 0

        df = df[feature_columns]

        proba = model.predict_proba(df)[0]

        phishing_score = round(
            proba[0] * 100,
            2
        )

        return phishing_score

    except:

        return 50


# -----------------------------------
# Main checker
# -----------------------------------
def check_url(url):

    if not url:
        return "⚠️ Please enter a URL"

    url = normalize_url(url)

    domain = get_domain(url)

    risk_score = 0

    reasons = []

    # -------------------------
    # DNS
    # -------------------------
    if not domain_resolves(domain):

        return (
            "🚫 Unsafe URL\n\n"
            f"Domain: {domain}\n"
            "Reason: domain does not resolve"
        )

    # -------------------------
    # SSL
    # -------------------------
    if not has_ssl(domain):

        risk_score += 25

        reasons.append(
            "SSL certificate missing"
        )

    # -------------------------
    # Domain age
    # -------------------------
    age = get_domain_age(domain)

    if age is not None:

        if age < 30:

            risk_score += 35

            reasons.append(
                f"very new domain ({age} days)"
            )

        elif age < 180:

            risk_score += 20

            reasons.append(
                f"recent domain ({age} days)"
            )

    # -------------------------
    # Redirects
    # -------------------------
    redirects = get_redirects(url)

    if redirects >= 3:

        risk_score += 15

        reasons.append(
            f"{redirects} redirects"
        )

    # -------------------------
    # Keywords
    # -------------------------
    suspicious_words = [
        "login",
        "verify",
        "secure",
        "update",
        "password",
        "signin",
        "account"
    ]

    if any(
        word in url.lower()
        for word in suspicious_words
    ):

        risk_score += 20

        reasons.append(
            "contains suspicious keywords"
        )

    # -------------------------
    # ML score
    # -------------------------
    ml_score = ml_risk_score(url)

    risk_score += ml_score * 0.3

    final_score = round(
        min(risk_score, 100),
        2
    )

    # -------------------------
    # Verdict
    # -------------------------
    if final_score >= 75:

        verdict = "🚫 Unsafe URL"

    elif final_score >= 40:

        verdict = "⚠️ Suspicious URL"

    else:

        verdict = "✅ Safe URL"

    message = (
        f"{verdict}\n\n"
        f"Domain: {domain}\n"
        f"Risk Score: {final_score}/100\n"
    )

    if age:
        message += f"Domain Age: {age} days\n"

    message += f"Redirects: {redirects}\n"

    if reasons:

        message += "\nReasons:\n"

        for r in reasons:
            message += f"- {r}\n"

    return message


# -----------------------------------
# QR checker
# -----------------------------------
def check_qr(image_path):

    try:

        from PIL import Image
        from pyzbar.pyzbar import decode

        img = Image.open(image_path)

        decoded = decode(img)

        if not decoded:

            return "❌ No QR code found"

        qr_url = decoded[0].data.decode(
            "utf-8"
        )

        result = check_url(qr_url)

        return (
            f"QR URL:\n{qr_url}\n\n"
            f"{result}"
        )

    except Exception as e:

        return f"❌ QR Error: {e}"