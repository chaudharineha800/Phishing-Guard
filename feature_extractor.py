import re
import math
from urllib.parse import urlparse
import tldextract

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "short.io",
    "rb.gy",
    "is.gd",
    "tiny.cc",
    "cutt.ly",
    "lnkd.in",
    "youtu.be"
}

BRAND_NAMES = {
    "paypal",
    "google",
    "amazon",
    "apple",
    "microsoft",
    "facebook",
    "instagram",
    "netflix",
    "linkedin",
    "bank"
}


def _normalize_url(url):
    url = str(url).strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return url


def _entropy(s):
    if not s:
        return 0

    freq = {}

    for c in s:
        freq[c] = freq.get(c, 0) + 1

    n = len(s)

    return -sum(
        (v / n) * math.log2(v / n)
        for v in freq.values()
    )


def extract_features(url):

    url = _normalize_url(url)

    parsed = urlparse(url)

    ext = tldextract.extract(url)

    domain = parsed.netloc.lower()

    subdomain = ext.subdomain

    features = {}

    features["url_length"] = len(url)

    features["domain_length"] = len(domain)

    features["subdomain_count"] = len(
        subdomain.split(".")
    ) if subdomain else 0

    features["path_length"] = len(parsed.path)

    features["query_length"] = len(parsed.query)

    features["num_dots"] = url.count(".")

    features["num_hyphens"] = url.count("-")

    features["num_digits"] = sum(
        c.isdigit() for c in url
    )

    features["has_https"] = int(
        url.startswith("https://")
    )

    features["has_ip"] = int(
        bool(
            re.search(
                r"\d+\.\d+\.\d+\.\d+",
                domain
            )
        )
    )

    suspicious_words = [
        "login",
        "verify",
        "secure",
        "update",
        "account",
        "signin",
        "confirm",
        "password",
        "bank"
    ]

    features["suspicious_word_count"] = sum(
        word in url.lower()
        for word in suspicious_words
    )

    features["is_url_shortener"] = int(
        domain in URL_SHORTENERS
    )

    features["domain_entropy"] = round(
        _entropy(domain),
        4
    )

    features["url_entropy"] = round(
        _entropy(url),
        4
    )

    features["has_at"] = int(
        "@" in url
    )

    features["has_punycode"] = int(
        "xn--" in domain
    )

    features["has_double_extension"] = int(
        bool(
            re.search(
                r"\.\w+\.\w+$",
                parsed.path.lower()
            )
        )
    )

    features["query_has_url"] = int(
        "http" in parsed.query.lower()
    )

    return features