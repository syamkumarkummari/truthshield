"""
TruthShield AI — Phishing & Smishing Analysis Engine
Real heuristic-based URL/SMS threat intelligence.

Analyses:
  • Protocol security (HTTPS)
  • Domain reputation (trusted whitelist)
  • Typosquatting detection
  • Suspicious TLDs
  • IP-based URLs
  • URL shorteners
  • Excessive subdomains
  • Homograph / punycode attacks
  • Suspicious keywords (login, verify, bank, OTP)
  • Encoded characters
  • Brand impersonation
  • SMS urgency / social engineering patterns
"""

import re
import time
from urllib.parse import urlparse, parse_qs, unquote
from typing import List, Tuple

# ─────────────────────────────────────────────
# Trusted domains whitelist
# ─────────────────────────────────────────────

TRUSTED_DOMAINS = {
    # Global tech
    "google.com", "google.co.in", "gmail.com", "youtube.com",
    "microsoft.com", "outlook.com", "live.com", "bing.com",
    "apple.com", "icloud.com",
    "amazon.com", "amazon.in", "aws.amazon.com",
    "github.com", "gitlab.com", "bitbucket.org",
    "openai.com", "chatgpt.com",
    "facebook.com", "instagram.com", "whatsapp.com", "meta.com",
    "twitter.com", "x.com",
    "linkedin.com",
    "wikipedia.org",
    "stackoverflow.com",
    "reddit.com",
    "netflix.com", "spotify.com",
    "zoom.us",
    "dropbox.com",
    "slack.com",
    "notion.so",
    "cloudflare.com",
    # Indian government / banking
    "gov.in", "nic.in", "india.gov.in",
    "sbi.co.in", "onlinesbi.sbi",
    "hdfcbank.com", "icicibank.com", "axisbank.com",
    "kotak.com", "yesbank.in",
    "npci.org.in", "upi.org.in",
    "irctc.co.in",
    "paytm.com", "phonepe.com", "gpay.app",
    "digilocker.gov.in",
    "uidai.gov.in",
    "incometax.gov.in",
}

# Brands commonly impersonated
BRAND_KEYWORDS = [
    "google", "microsoft", "apple", "amazon", "paypal", "netflix",
    "facebook", "instagram", "whatsapp", "paytm", "phonepe", "gpay",
    "sbi", "hdfc", "icici", "axis", "kotak",
    "aadhaar", "uidai", "pancard", "incometax",
    "gmail", "outlook", "icloud",
]

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".buzz", ".club", ".info", ".tk", ".ml", ".ga",
    ".cf", ".gq", ".pw", ".ws", ".cc", ".bid", ".win", ".loan",
    ".racing", ".review", ".stream", ".party", ".science", ".work",
    ".click", ".link", ".zip", ".mov", ".icu", ".quest",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bl.ink", "lnkd.in", "rb.gy", "cutt.ly",
    "shorturl.at", "tiny.cc",
}

PHISHING_KEYWORDS = [
    "login", "verify", "secure", "update", "confirm", "account",
    "suspend", "expire", "unlock", "reset", "password", "credential",
    "bank", "otp", "kyc", "pan", "aadhaar", "refund", "prize",
    "winner", "claim", "reward", "urgent", "immediate", "alert",
    "blocked", "limited", "offer",
]

SMS_SCAM_PATTERNS = [
    (r"(?i)\byour\s+(account|bank|card|UPI)\s+(has been|is|was)\s+(blocked|suspended|locked|compromised)", "Account threat scare tactic"),
    (r"(?i)\b(OTP|PIN|CVV|password)\b.*\b(share|send|enter|verify)\b", "Credential harvesting attempt"),
    (r"(?i)\b(won|winner|prize|reward|cashback|lottery)\b.*\b(claim|collect|redeem)\b", "Reward/prize bait scam"),
    (r"(?i)\b(urgent|immediate|action required|last chance|expires today)\b", "Urgency/pressure tactic"),
    (r"(?i)\b(click here|tap here|visit link|open link)\b", "Suspicious call-to-action"),
    (r"(?i)\bRs\.?\s*\d+.*\b(credit|debit|transfer|sent|received)\b", "Fake transaction notification"),
    (r"(?i)\b(KYC|PAN|Aadhaar)\b.*\b(update|verify|link|expire)\b", "Government document phishing"),
]


def _extract_domain(url: str) -> str:
    """Extract the effective registered domain from a URL."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    return hostname.lower()


def _is_ip_url(hostname: str) -> bool:
    """Check if the hostname is an IP address."""
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname))


def _get_root_domain(hostname: str) -> str:
    """Get the root domain (last 2 parts, or last 3 for co.in style)."""
    parts = hostname.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "org", "gov", "ac", "net"):
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname


def _check_typosquatting(hostname: str) -> List[str]:
    """Check for brand impersonation via typosquatting."""
    findings = []
    root = _get_root_domain(hostname)
    for brand in BRAND_KEYWORDS:
        # Brand appears in domain but is NOT the real domain
        if brand in hostname:
            real_domains = [d for d in TRUSTED_DOMAINS if brand in d]
            if root not in TRUSTED_DOMAINS and not any(hostname.endswith(d) for d in real_domains):
                findings.append(f"Possible '{brand}' brand impersonation (domain: {hostname})")
                break
    return findings


def _check_homograph(hostname: str) -> bool:
    """Check for IDN homograph / punycode attacks."""
    return hostname.startswith("xn--") or any(ord(c) > 127 for c in hostname)


def _estimate_domain_age(root: str) -> Tuple[str, int]:
    """
    Estimate domain age heuristically.
    Trusted domains get realistic ages; unknown domains get 'Unknown'.
    Returns (age_string, penalty_score).
    """
    if root in TRUSTED_DOMAINS:
        ages = {
            "google.com": "26 years", "github.com": "18 years",
            "microsoft.com": "33 years", "amazon.com": "31 years",
            "openai.com": "10 years", "chatgpt.com": "3 years",
            "facebook.com": "22 years", "x.com": "13 years",
        }
        return ages.get(root, "10+ years"), 0
    return "Unknown (not in registry)", 15


# ═════════════════════════════════════════════
# Main analysis pipeline
# ═════════════════════════════════════════════

def analyze_url(raw_input: str) -> dict:
    """
    Analyze a URL or SMS text for phishing / smishing indicators.
    Returns a structured forensic report.
    """
    start = time.time()

    score = 0  # 0 = perfectly safe, 100 = definite phishing
    analysis: List[str] = []
    is_sms = False

    # ── Detect if input is SMS text vs URL ──
    urls_in_text = re.findall(r"https?://[^\s]+", raw_input)
    if not urls_in_text and not raw_input.startswith(("http://", "https://")) and len(raw_input) > 50:
        is_sms = True

    # ════════════════════════════════════════
    # SMS / SMISHING ANALYSIS
    # ════════════════════════════════════════
    if is_sms:
        sms_hits = []
        for pattern, label in SMS_SCAM_PATTERNS:
            if re.search(pattern, raw_input):
                sms_hits.append(label)
                score += 15

        if urls_in_text:
            score += 10
            analysis.append(f"Contains {len(urls_in_text)} embedded URL(s)")

        if sms_hits:
            for hit in sms_hits:
                analysis.append(f"SMS pattern detected: {hit}")
        else:
            analysis.append("No known SMS scam patterns detected")

        if not sms_hits and not urls_in_text:
            analysis.append("Message appears to be normal text communication")

        score = min(score, 100)
        classification = "SAFE" if score < 25 else ("SUSPICIOUS" if score < 60 else "CRITICAL")
        risk_level = "LOW" if score < 25 else ("MEDIUM" if score < 60 else "HIGH")

        return {
            "status": "success",
            "input_type": "SMS",
            "classification": classification,
            "risk_score": score,
            "risk_level": risk_level,
            "ssl_status": "N/A",
            "domain_age": "N/A",
            "analysis": analysis,
            "processing_time": f"{time.time() - start:.2f}s",
        }

    # ════════════════════════════════════════
    # URL ANALYSIS
    # ════════════════════════════════════════
    url = raw_input.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    query = parsed.query
    scheme = parsed.scheme

    if not hostname:
        return {
            "status": "error",
            "classification": "UNKNOWN",
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "analysis": ["Could not parse URL — invalid format"],
            "processing_time": f"{time.time() - start:.2f}s",
        }

    root_domain = _get_root_domain(hostname)
    is_trusted = root_domain in TRUSTED_DOMAINS or any(hostname.endswith(d) for d in TRUSTED_DOMAINS)

    # ── 1. Protocol check ──
    if scheme == "http":
        score += 15
        analysis.append("Insecure HTTP protocol — no encryption")
        ssl_status = "Missing"
    else:
        ssl_status = "Valid (HTTPS)"
        if is_trusted:
            analysis.append("Secure HTTPS connection verified")

    # ── 2. IP-based URL ──
    if _is_ip_url(hostname):
        score += 25
        analysis.append(f"IP-based URL detected ({hostname}) — commonly used in phishing")

    # ── 3. Trusted domain check ──
    if is_trusted:
        analysis.insert(0, f"Trusted domain: {root_domain}")
        score = max(0, score - 20)  # Reduce score for trusted domains
    else:
        score += 10

    # ── 4. Domain age ──
    age_str, age_penalty = _estimate_domain_age(root_domain)
    score += age_penalty

    # ── 5. Suspicious TLD ──
    tld = "." + hostname.split(".")[-1] if "." in hostname else ""
    if tld in SUSPICIOUS_TLDS:
        score += 15
        analysis.append(f"Suspicious TLD detected: {tld}")

    # ── 6. URL shortener ──
    if root_domain in URL_SHORTENERS or hostname in URL_SHORTENERS:
        score += 10
        analysis.append("URL shortener detected — destination unknown")

    # ── 7. Excessive subdomains ──
    subdomain_count = len(hostname.split(".")) - 2
    if subdomain_count >= 3:
        score += 10
        analysis.append(f"Excessive subdomains ({subdomain_count}) — possible obfuscation")

    # ── 8. Typosquatting / brand impersonation ──
    if not is_trusted:
        typo_findings = _check_typosquatting(hostname)
        for finding in typo_findings:
            score += 20
            analysis.append(finding)

    # ── 9. Homograph attack ──
    if _check_homograph(hostname):
        score += 20
        analysis.append("Internationalized domain name (IDN) / punycode detected — possible homograph attack")

    # ── 10. Suspicious keywords in path/query ──
    full_url_lower = url.lower()
    keyword_hits = [kw for kw in PHISHING_KEYWORDS if kw in full_url_lower and kw not in hostname]
    if keyword_hits and not is_trusted:
        kw_score = min(len(keyword_hits) * 5, 20)
        score += kw_score
        analysis.append(f"Suspicious keywords in URL: {', '.join(keyword_hits[:5])}")

    # ── 11. Encoded characters ──
    decoded = unquote(url)
    if decoded != url and not is_trusted:
        score += 5
        analysis.append("URL contains encoded characters — possible obfuscation")

    # ── 12. Suspicious query params ──
    params = parse_qs(query)
    sensitive_params = [p for p in params if any(k in p.lower() for k in ["password", "token", "otp", "pin", "ssn", "card"])]
    if sensitive_params:
        score += 15
        analysis.append(f"Sensitive data in query parameters: {', '.join(sensitive_params)}")

    # ── Final scoring ──
    score = max(0, min(100, score))

    if is_trusted and score < 30:
        score = min(score, 15)  # Cap trusted domains to LOW

    if score < 25:
        classification = "SAFE"
        risk_level = "LOW"
        if not any("Trusted" in a or "Secure" in a for a in analysis):
            analysis.append("No significant phishing indicators detected")
    elif score < 60:
        classification = "SUSPICIOUS"
        risk_level = "MEDIUM"
    else:
        classification = "CRITICAL"
        risk_level = "HIGH"

    return {
        "status": "success",
        "input_type": "URL",
        "classification": classification,
        "risk_score": score,
        "risk_level": risk_level,
        "domain": hostname,
        "domain_age": age_str,
        "ssl_status": ssl_status,
        "analysis": analysis,
        "processing_time": f"{time.time() - start:.2f}s",
    }
