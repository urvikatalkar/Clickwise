"""Usage:  py test_feed.py openphish.txt phish   |   py test_feed.py legit.txt legit"""
import sys
import warnings
warnings.filterwarnings("ignore")
from app import classify_url, normalize_url

path, kind = sys.argv[1], sys.argv[2]
urls = [l.strip() for l in open(path, encoding="utf-8") if l.strip()][:300]
wrong = 0
for u in urls:
    r = classify_url(normalize_url(u))
    flagged = r["risk_label"] != "LOW"
    if (kind == "phish" and not flagged) or (kind == "legit" and flagged):
        wrong += 1
        print("WRONG", r["risk_label"], r["risk_pct"], u)
total = len(urls)
if kind == "phish":
    print(f"Phishing caught: {total - wrong}/{total} ({(total - wrong) / total:.1%})")
else:
    print(f"False alarms: {wrong}/{total} ({wrong / total:.1%})")
