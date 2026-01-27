WEIGHTS = {
    "URGENT_LANGUAGE": 10,
    "IP_IN_URL": 25,
    "SUSPICIOUS_TLD": 15,
    "SPOOFED_SENDER": 30,
    "REPLY_TO_MISMATCH": 30,
    "URL_OBFUSCATION": 20    # For @ usage or Punycode (xn--)
}

# Max points allowed per category (to prevent one rule dominating)
CAPS = {
    "URGENT_LANGUAGE": 20,
    "URL_CHECKS": 50,
    "URL_OBFUSCATION": 20 
}

THRESHOLD = 40

# Risk Levels defined relative to the THRESHOLD.
# we asses by this rule: Score >= ratio * THRESHOLD
RISK_MAPPING = [
    {"label": "High",   "threshold_multiplier": 1.0}, 
    {"label": "Medium", "threshold_multiplier": 0.5},
    {"label": "Low",    "threshold_multiplier": 0.0}
]

DOMAIN_SIMILARITY_THRESHOLD = 0.8

# Using regex strings for word boundaries
KEYWORDS = [
    r"\burgent\b", r"\bverify\b", r"\baccount\b", 
    r"\bsuspended\b", r"\bimmediately\b", r"action required",
    r"\bupdate\b", r"\bpassword\b", r"\blogin\b",
    r"\bwin\b", r"\bprize\b", r"\bfree\b", r"\bclick here\b",
    r"\bchance\b", r"\blimited time\b", r"\bgiveaway\b", r"\bearn\b" 
]

SUSPICIOUS_TLDS = {".xyz", ".top", ".zip", ".gq", ".work"}

# Allowed domains for specific brands
TRUSTED_DOMAINS = {
    "paypal": {"paypal.com", "paypal.co.uk", "paypal.me"},
    "google": {"google.com", "gmail.com"},
    "microsoft": {"microsoft.com", "office.com"},
    "upwind": {"upwind.io"}
}