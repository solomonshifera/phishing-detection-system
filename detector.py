import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "account", "update", "secure",
    "banking", "password", "confirm", "wallet", "bonus", "urgent",
    "suspended", "paypal", "ebay", "amazon", "microsoft", "apple",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
}

DEFAULT_ALLOWLIST = {
    "example.com", "google.com", "github.com", "python.org", "microsoft.com",
}


def analyze_url(raw_url: str, custom_blocklist=None, allowlist=None):
    blocked_domains = {d.strip().lower() for d in (custom_blocklist or set())}
    allowed_domains = DEFAULT_ALLOWLIST | {d.strip().lower() for d in (allowlist or set())}

    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    breakdown = []
    indicators = []
    score = 0

    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
    except ValueError:
        breakdown.append({"rule": "Malformed URL/IPv6", "points": 80})
        return {
            "url": url,
            "hostname": "",
            "status": "Suspicious",
            "risk_score": 80,
            "indicators": [
                "Malformed or invalid URL/IPv6 format detected (cannot be parsed safely)."
            ],
            "breakdown": breakdown,
        }

    # Check custom blocklist first
    if hostname and any(hostname == d or hostname.endswith("." + d) for d in blocked_domains):
        breakdown.append({"rule": "Custom Blocklist", "points": 100})
        indicators.append(f"Domain '{hostname}' is on your custom blocklist.")
        return {
            "url": url,
            "hostname": hostname,
            "status": "Suspicious",
            "risk_score": 100,
            "indicators": indicators,
            "breakdown": breakdown,
        }

    is_allowed = bool(hostname) and any(
        hostname == d or hostname.endswith("." + d) for d in allowed_domains
    )

    # 1. HTTPS Check
    if parsed.scheme != "https":
        pts = 15 if is_allowed else 25
        score += pts
        breakdown.append({"rule": "Missing HTTPS", "points": pts})
        indicators.append("Missing HTTPS: Connection is not encrypted.")
    else:
        indicators.append("HTTPS is enabled (positive indicator).")

    # 2. URL Length Check
    if len(url) > 75:
        pts = 10 if is_allowed else 20
        score += pts
        breakdown.append({"rule": "Long URL", "points": pts})
        indicators.append(f"Long URL ({len(url)} characters): Phishing URLs often hide real domains.")
    elif len(url) > 54:
        score += 10
        breakdown.append({"rule": "Moderate URL Length", "points": 10})
        indicators.append(f"Moderately long URL ({len(url)} characters).")

    # 3. IP Address Usage Check
    try:
        ipaddress.ip_address(hostname)
        score += 35
        breakdown.append({"rule": "IP Address Host", "points": 35})
        indicators.append("Uses an IP address instead of a standard domain name.")
    except ValueError:
        pass

    # 4. Domain Structure, Subdomains & Hyphens
    if hostname.count(".") >= 3:
        score += 20
        breakdown.append({"rule": "Excessive Subdomains", "points": 20})
        indicators.append(f"Excessive subdomains ({hostname.count('.')} dots in hostname).")

    if "-" in hostname:
        score += 10
        breakdown.append({"rule": "Hyphen in Domain", "points": 10})
        indicators.append("Hyphen found in domain name (often used in lookalike domains).")

    # 5. Punycode / IDN Homograph Check
    if "xn--" in hostname:
        score += 30
        breakdown.append({"rule": "Punycode/IDN", "points": 30})
        indicators.append("Contains Punycode ('xn--'), which can indicate an IDN homograph attack.")

    # 6. URL Shortener Check
    if hostname in URL_SHORTENERS:
        score += 20
        breakdown.append({"rule": "URL Shortener", "points": 20})
        indicators.append(f"Uses URL shortening service ({hostname}); final destination is hidden.")

    # 7. Port & Redirect Clues
    if parsed.port not in (None, 80, 443):
        score += 15
        breakdown.append({"rule": "Non-standard Port", "points": 15})
        indicators.append(f"Uses non-standard port :{parsed.port}.")

    if re.search(r"(redirect=|url=|next=|return=)", url.lower()):
        score += 15
        breakdown.append({"rule": "Redirect Parameter", "points": 15})
        indicators.append("Contains open-redirect style query parameter.")

    # 8. '@' Symbol Obfuscation
    if "@" in url:
        score += 25
        breakdown.append({"rule": "'@' Obfuscation", "points": 25})
        indicators.append("Contains '@' symbol, which can obscure the actual destination.")

    # 9. Suspicious Keywords
    lower_url = url.lower()
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url]
    if found_keywords:
        pts = min(len(found_keywords) * 10, 30)
        score += pts
        breakdown.append({"rule": "Suspicious Keywords", "points": pts})
        indicators.append(f"Suspicious keywords detected: {', '.join(found_keywords)}.")

    if is_allowed and score < 50:
        indicators.append("Matches known allowlisted domain (reduced false-positive weight).")

    score = min(score, 100)
    if score >= 50:
        status = "Suspicious"
    elif score >= 25:
        status = "Potentially Risky"
    else:
        status = "Likely Safe"

    return {
        "url": url,
        "hostname": hostname,
        "status": status,
        "risk_score": score,
        "indicators": indicators,
        "breakdown": breakdown,
    }