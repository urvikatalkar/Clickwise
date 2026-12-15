"""Shared URL feature extraction for ClickWise (RF + SVM + NB)."""

from __future__ import annotations

import math
import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "account",
    "bank", "confirm", "password", "signin", "webscr",
    "ebayisapi", "paypal", "submit", "redirect", "free",
    "malware", "download", "install", "exe", "setup",
    "click", "prize", "winner", "lucky", "urgent",
]

SUSPICIOUS_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq", ".ws", ".xyz",
    ".top", ".click", ".loan", ".win", ".bid",
    ".racing", ".stream", ".download", ".zip",
    ".review", ".country", ".kim", ".science",
]

FREE_HOSTING_PROVIDERS = [
    "000webhostapp", "weebly", "wix", "web.app",
    "myqcloud", "weeblysite", "blogspot",
    "netlify", "glitch.me", "firebaseapp",
    "pages.dev", "surge.sh",
]

TRUSTED_DOMAINS = [
       # Banking & Government
    "rbi.org.in", "sbi.co.in", "icicibank.com",
    "hdfcbank.com", "axisbank.com", "paytm.com",
    "india.gov.in", "uidai.gov.in", "irctc.co.in",
    "incometax.gov.in", "somaiya.edu", "somaiya.edu.in",
    "onlinesbi.sbi", "onlinesbi.com", "npci.org.in", "nptel.ac.in",

    # Popular Platforms
    "google.com", "youtube.com", "microsoft.com",
    "openai.com", "chatgpt.com", "claude.ai",
    "github.com", "wikipedia.org", "linkedin.com",
    "microsoftonline.com", "office.com", "outlook.com", "live.com",
    "amazon.in", "flipkart.com", "apple.com",
    "instagram.com", "facebook.com", "whatsapp.com"

]

FEATURE_NAMES = [
    "url_length", "domain_length", "is_ip_address", "has_https",
    "subdomain_count", "digit_ratio", "special_char_count",
    "has_at_symbol", "hyphen_count",
    "dot_count", "has_suspicious_kw", "url_entropy",
    "has_suspicious_tld", "uses_free_hosting",
]

AUGMENTED_LEGIT_URLS = [
    "https://in.linkedin.com/", "https://uk.linkedin.com/",
    "https://www.linkedin.com/in/profile", "https://www.linkedin.com/jobs/",
    "https://gemini.google.com/", "https://mail.google.com/",
    "https://drive.google.com/", "https://docs.google.com/document/",
    "https://www.hdfc.bank.in/", "https://www.rbi.org.in/",
    "https://www.sbi.co.in/web/personal-banking",
    "https://www.icicibank.com/personal-banking/",
    "https://chatgpt.com/", "https://claude.ai/new",
    "https://kpmg.com/in/en.html", "https://www.coursera.org/learn/",
    "https://www.bbc.com/news/world/", "https://www.india.gov.in/topics/",
    "https://www.microsoft.com/en-in/", "https://www.amazon.in/s?k=laptop",
    "https://www.youtube.com/watch?v=abc123", "https://github.com/topics/python",
    "https://stackoverflow.com/questions/", "https://en.wikipedia.org/wiki/Phishing",
    "https://www.irctc.co.in/nget/train-search", "https://www.uidai.gov.in/en/contact-support/",
    "https://meet.google.com/", "https://www.reddit.com/r/python/",
]


def compute_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


# Endings only verified organisations can register (government, banks, academic institutions)
TRUSTED_SUFFIXES = (".gov.in", ".nic.in", ".bank.in")


def is_trusted(domain_clean: str) -> bool:
    if domain_clean.endswith(TRUSTED_SUFFIXES):
        return True
    return any(
        domain_clean == trusted or domain_clean.endswith("." + trusted)
        for trusted in TRUSTED_DOMAINS
    )


# Hosts where ANYONE can publish a page - never auto-trust these
USER_CONTENT_HOSTS = [
    "sites.google.com", "docs.google.com", "drive.google.com", "forms.google.com",
    "storage.googleapis.com", "github.io", "githubusercontent.com", "blogspot.com",
]

# Piracy / betting / adult brands: not phishing, but high-risk (malvertising, fake downloads)
RISKY_BRANDS = [
    "dramacool", "kissasian", "kisskh", "kissh", "stake", "1xbet", "bet365", "123movies",
    "fmovies", "putlocker", "yts", "movierulz", "tamilrockers", "gomovies", "9anime",
]

REDIRECT_HINTS = ("redirect", "url=")


def _embedded_hosts(url: str) -> list[str]:
    """Hosts of any other URL hidden inside the path/query (e.g. ?url=http://evil.tk)."""
    from urllib.parse import unquote
    parsed = urlparse(url if url.startswith(("http://", "https://")) else "http://" + url)
    tail = unquote(parsed.path + "?" + parsed.query).lower()
    hosts = re.findall(r"https?://([^/\\\s&?#]+)", tail)
    return [h.split("@")[-1].split(":")[0].removeprefix("www.") for h in hosts]


def is_trusted_url(url: str) -> bool:
    """Whitelist check on the FULL url, not just the hostname."""
    parsed = urlparse(url if url.startswith(("http://", "https://")) else "http://" + url)
    host = (parsed.hostname or "").removeprefix("www.")
    if not is_trusted(host):
        return False
    if any(host == h or host.endswith("." + h) for h in USER_CONTENT_HOSTS):
        return False
    tail = (parsed.path + "?" + parsed.query).lower()
    if any(not is_trusted(h) for h in _embedded_hosts(url)) or any(k in tail for k in REDIRECT_HINTS):
        return False
    return True


def check_risky_content(domain: str) -> tuple[bool, str]:
    labels = domain.split(".")
    for b in RISKY_BRANDS:
        if any(l == b or (len(b) >= 7 and l.startswith(b)) for l in labels):
            return True, "Known high-risk site category (piracy / betting). These often serve malicious ads and fake downloads."
    return False, ""


# Brand -> its real domains. A brand name inside any OTHER domain = impersonation.
BRAND_DOMAINS = {
    "spotify": ("spotify.com",), "roblox": ("roblox.com",), "whatsapp": ("whatsapp.com",),
    "falabella": ("falabella.com",), "tangem": ("tangem.com",), "netflix": ("netflix.com",),
    "paypal": ("paypal.com",), "metamask": ("metamask.io",), "binance": ("binance.com",),
    "coinbase": ("coinbase.com",), "instagram": ("instagram.com",), "facebook": ("facebook.com",),
    "microsoft": ("microsoft.com", "microsoftonline.com", "office.com", "live.com", "outlook.com", "windows.net", "azure.com", "bing.com"), "telegram": ("telegram.org", "t.me"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.fr", "amazonaws.com", "amazon.jobs"),
    "steamcommunity": ("steamcommunity.com",), "steampowered": ("steampowered.com",),
    "dhl": ("dhl.com", "dhl.de"), "dpd": ("dpd.com", "dpd.co.uk", "dpd.de"),
    "fedex": ("fedex.com",), "icloud": ("icloud.com",), "dropbox": ("dropbox.com",),
}

# Link shorteners hide the real destination
SHORTENERS = ("bit.ly", "tinyurl.com", "goo.su", "cutt.ly", "is.gd", "t.co", "rebrand.ly", "ow.ly", "shorturl.at", "tiny.cc", "rb.gy")

# Cheap / free infrastructure that phishing kits love (a mild signal, not a verdict)
CHEAP_SUFFIXES = (
    ".cyou", ".site", ".online", ".shop", ".icu", ".buzz", ".store", ".sbs",
    ".vercel.app", ".pages.dev", ".netlify.app", ".workers.dev", ".web.app", ".github.io",
)


def check_brand_impersonation(domain: str) -> tuple[bool, str]:
    for brand, reals in BRAND_DOMAINS.items():
        if brand in domain and not any(domain == r or domain.endswith("." + r) for r in reals):
            return True, f"Domain contains the brand '{brand}' but is not the real {reals[0]}."
    return False, ""


def check_cheap_infra(domain: str) -> tuple[bool, str]:
    if domain.endswith(CHEAP_SUFFIXES):
        return True, "Hosted on a cheap or free domain/hosting type that is often abused for short-lived scams."
    return False, ""


def check_path_keywords(url: str) -> tuple[bool, str]:
    """Path/query is judged by rules, not by the models (see extract_features)."""
    parsed = urlparse(url if url.startswith(("http://", "https://")) else "http://" + url)
    tail = (parsed.path + "?" + parsed.query).lower()
    hits = [k for k in SUSPICIOUS_KEYWORDS if k in tail]
    if len(hits) >= 2:
        return True, "The page path asks for sensitive actions (" + ", ".join(hits[:3]) + ")."
    return False, ""


def check_open_redirect(url: str) -> tuple[bool, str]:
    """Another, untrusted website hidden inside the path/query (open redirect)."""
    if any(not is_trusted(h) for h in _embedded_hosts(url)):
        return True, "This link forwards to a different website hidden inside the URL."
    return False, ""


def check_typosquat(domain: str) -> tuple[bool, str]:
    """Brand typos like 'steamcommunite' (vs steamcommunity) or 'reblox' (vs roblox)."""
    from difflib import SequenceMatcher
    parts = [p for label in domain.split(".") for p in label.split("-")]
    for brand, reals in BRAND_DOMAINS.items():
        if len(brand) < 5 or any(domain == r or domain.endswith("." + r) for r in reals):
            continue
        for p in parts:
            if p != brand and len(p) >= 5 and SequenceMatcher(None, p, brand).ratio() >= 0.83:
                return True, f"'{p}' looks like a misspelling of '{brand}'."
    return False, ""


def check_shortener(domain: str) -> tuple[bool, str]:
    if any(domain == s or domain.endswith("." + s) for s in SHORTENERS):
        return True, "Shortened link: the real destination is hidden until you open it."
    return False, ""


def normalize_url(url: str) -> str:
    """URL canonicalization: trim, lowercase, drop trailing slash(es), add scheme."""
    url = (url or "").strip().lower().rstrip("/")
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        return "https://" + url
    return url


def extract_domain(url: str) -> str:
    """Hostname without 'www.' (e.g. 'sbi.co.in' from 'https://www.sbi.co.in/login')."""
    host = urlparse(url if url.startswith(("http://", "https://")) else "http://" + url).hostname or ""
    return host.removeprefix("www.")


def check_hidden_risks(url: str, domain: str) -> tuple[bool, str]:
    """Rule engine for threats pure ML tends to miss: raw IPs and Punycode homoglyphs."""
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        return True, "Raw IP address used instead of a domain name."
    for t in TRUSTED_DOMAINS:
        if re.search(r"(^|[.\-])" + re.escape(t) + r"($|[.\-])", domain) and not is_trusted(domain):
            return True, f"Looks like it is impersonating {t}, but the real domain is different."
    if "xn--" in url:
        return True, "Hidden foreign characters detected (homoglyph / Punycode attack)."
    return False, ""


def extract_features(url: str) -> dict:
    empty = {name: 0 for name in FEATURE_NAMES}
    # PhiUSIIL quirk: nearly every legit URL starts with www. and almost no phishing URL does,
    # so www. would act as a shortcut. Remove it before computing any feature.
    url = re.sub(r"^(https?://)www\.", r"\1", url or "", flags=re.IGNORECASE)
    # Second quirk: a lone trailing slash after the host (https://site.com/) is almost never
    # labelled legitimate. Browsers add it to every address, so remove it too.
    url = re.sub(r"^(https?://[^/?#]+)/(?=$|[?#])", r"\1", url, flags=re.IGNORECASE)
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        if "@" in domain:
            domain = domain.split("@")[-1]
        if ":" in domain:
            domain = domain.split(":")[0]
        path = parsed.path.lower()
        query = parsed.query.lower()
        url_lower = url.lower()
        domain_clean = re.sub(r"^www\.", "", domain)
        trusted = is_trusted_url(url)
        # DOMAIN-LEVEL features only. In PhiUSIIL no legit URL has a path/query (0%) but 28% of
        # phishing URLs do, so path-based features taught the models "any path = phishing".
        base = f"{parsed.scheme}://{domain_clean}"

        return {
            "url_length": len(base),
            "domain_length": len(domain_clean),
            "is_ip_address": 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain_clean) else 0,
            "has_https": 1 if parsed.scheme == "https" else 0,
            "subdomain_count": 0 if trusted else max(domain_clean.count(".") - 1, 0),
            "digit_ratio": round(sum(ch.isdigit() for ch in base) / max(len(base), 1), 6),
            "special_char_count": len(re.findall(r"[@\-_\%~!*\(\),]", base)),
            "has_at_symbol": 1 if "@" in parsed.netloc else 0,   # userinfo only, not /@user paths
            "hyphen_count": domain_clean.count("-"),
            "dot_count": base.count("."),
            "has_suspicious_kw": 1 if any(kw in domain_clean for kw in SUSPICIOUS_KEYWORDS) and not trusted else 0,
            "url_entropy": compute_entropy(domain_clean),
            "has_suspicious_tld": 1 if any(domain_clean.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0,
            "uses_free_hosting": 1 if any(host in domain_clean for host in FREE_HOSTING_PROVIDERS) else 0,
        }
    except Exception:
        return empty


def explain_features(features: dict) -> list[dict]:
    signals = []
    if features.get("has_https"):
        signals.append({"icon": "✓", "title": "HTTPS detected", "detail": "The connection uses HTTPS."})
    else:
        signals.append({"icon": "⚠", "title": "No HTTPS", "detail": "The URL uses HTTP instead of HTTPS."})

    if features.get("is_ip_address"):
        signals.append({"icon": "!", "title": "IP address in URL", "detail": "Using an IP instead of a domain often hides identity."})
    if features.get("has_suspicious_kw"):
        signals.append({"icon": "!", "title": "Sensitive keywords", "detail": "Words like login, verify, OTP or bank are common in phishing links."})
    if features.get("has_suspicious_tld"):
        signals.append({"icon": "!", "title": "Suspicious domain ending", "detail": "The TLD is often used by disposable phishing sites."})
    if features.get("uses_free_hosting"):
        signals.append({"icon": "!", "title": "Free hosting", "detail": "The domain uses a free-hosting provider commonly abused in scams."})
    if features.get("has_at_symbol"):
        signals.append({"icon": "!", "title": "@ symbol in URL", "detail": "The @ character can hide the real destination."})
    if features.get("subdomain_count", 0) >= 2:
        signals.append({"icon": "!", "title": "Unusual subdomains", "detail": "Multiple subdomains can impersonate a trusted brand."})
    if features.get("url_length", 0) > 75:
        signals.append({"icon": "!", "title": "Very long URL", "detail": "Long URLs are sometimes used to hide the real destination."})
    if features.get("digit_ratio", 0) > 0.2:
        signals.append({"icon": "!", "title": "Many digits", "detail": "A high digit ratio is a common phishing URL pattern."})

    if len(signals) == 1 and features.get("has_https"):
        signals.append({"icon": "✓", "title": "No major warning signals", "detail": "URL structure looks relatively normal."})
    return signals


def format_features(features: dict) -> dict:
    """Human-readable version of the raw feature dict for the UI."""
    yn = lambda key: "Yes" if features.get(key) else "No"
    return {
        "Uses HTTPS": yn("has_https"),
        "URL Length": str(features.get("url_length", 0)),
        "Domain Length": str(features.get("domain_length", 0)),
        "Subdomains": str(features.get("subdomain_count", 0)),
        "Digit Ratio": f"{round(features.get('digit_ratio', 0) * 100, 1)}%",
        "IP Address Used": yn("is_ip_address"),
        "Suspicious Keywords": yn("has_suspicious_kw"),
        "Suspicious TLD": yn("has_suspicious_tld"),
        "Free Hosting": yn("uses_free_hosting"),
        "@ Symbol": yn("has_at_symbol"),
        "URL Entropy": str(round(features.get("url_entropy", 0), 2)),
    }


VERDICTS = {"LOW": "SAFE", "MEDIUM": "SUSPICIOUS", "HIGH": "DANGEROUS"}


def detect_attack_type(url: str, features: dict, label: str) -> dict:
    """Best-guess attack category from URL structure (heuristic, shown next to the ML score)."""
    u = url.lower()
    kws = [k for k in SUSPICIOUS_KEYWORDS if k in u]
    if label == "LOW":
        return {"name": "No attack pattern", "detail": "Nothing in this URL resembles a known fraud technique."}
    if "xn--" in u:
        return {"name": "Homograph Spoofing", "detail": "Look-alike foreign characters imitate a real brand's domain."}
    if features.get("is_ip_address"):
        return {"name": "IP-Based Phishing", "detail": "Raw IPs are used to dodge domain blacklists and hide the owner."}
    if features.get("has_at_symbol"):
        return {"name": "URL Obfuscation", "detail": "Text before '@' is ignored by browsers, hiding the true destination."}
    if any(k in kws for k in ("malware", "download", "install", "exe", "setup")):
        return {"name": "Malware Distribution", "detail": "Link pushes a download or installer that may carry malicious software."}
    if any(k in kws for k in ("prize", "winner", "lucky", "free", "urgent")):
        return {"name": "Prize / Urgency Scam", "detail": "Bait words like 'winner' or 'urgent' pressure you into acting fast."}
    if kws and (features.get("subdomain_count", 0) >= 2 or features.get("hyphen_count", 0) >= 1):
        return {"name": "Credential Phishing", "detail": "Brand-style subdomains with login words try to steal passwords or OTPs."}
    if features.get("uses_free_hosting"):
        return {"name": "Free-Hosted Phishing Page", "detail": "Throwaway pages on free hosts are a favourite for short-lived scams."}
    if features.get("has_suspicious_tld"):
        return {"name": "Disposable-Domain Scam", "detail": "Cheap domain endings are bulk-registered for short-lived fraud."}
    if kws:
        return {"name": "Credential Phishing", "detail": "Sensitive keywords suggest an attempt to collect login details."}
    return {"name": "Generic Phishing Pattern", "detail": "URL structure statistically matches known phishing links."}
