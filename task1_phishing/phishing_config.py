WEIGHTS = {
    "URGENT_LANGUAGE": 15,
    "IP_IN_URL": 25,
    "SUSPICIOUS_TLD": 15,
    "SPOOFED_SENDER": 30,
    "REPLY_TO_MISMATCH": 30,
    "URL_OBFUSCATION": 20,    # For @ usage or Punycode (xn--)
    "BRAND_MISMATCH": 20,   # After Kaggle dataset
}

# Max points allowed per category (to prevent one rule dominating)
CAPS = {
    "URGENT_LANGUAGE": 50,
    "URL_CHECKS": 60,
    "URL_OBFUSCATION": 20,
    "BRAND_CHECK": 50
}

THRESHOLD = 30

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
    r"\bupdate\b", r"\bpassword\b", r"\blogin\b", r"\bpayment\b",
    r"\bwin\b", r"\bprize\b", r"\bfree\b", r"\bclick\b",
    r"\bchance\b", r"\blimited time\b", r"\bgiveaway\b", r"\bearn\b",
    r"\bquota\b", r"\bexceeded\b", r"\bcapacity\b", r"\bde-activat", r"\bvalidate\b"
]
KEYWORDS_HIT_MULTIPLIER = 0.75  # Each keyword hit adds this multiplier to the base URGENT_LANGUAGE weight

SUSPICIOUS_TLDS = {".xyz", ".top", ".zip", ".gq", ".work"}

# Allowed domains for specific brands
TRUSTED_DOMAINS = {
    # First and Only
    "upwind": {"upwind.io"},

    # Payments
    "paypal": {
        "paypal.com", "paypal.co.uk", "paypal.de", "paypal.fr", "paypal.it",
        "paypal.es", "paypal.ca", "paypal.com.au", "paypal.com.br", "paypal.me"
    },
    "stripe": {"stripe.com"},
    "wise": {"wise.com"},

    # Google / Alphabet
    "google": {
        "google.com", "gmail.com", "googlemail.com",
        "accounts.google.com", "googleusercontent.com"
    },
    "youtube": {"youtube.com", "youtu.be"},

    # Microsoft
    "microsoft": {
        "microsoft.com", "office.com", "live.com", "outlook.com", "hotmail.com",
        "microsoftonline.com"
    },

    # Apple
    "apple": {"apple.com", "icloud.com"},

    # Meta
    "meta": {"meta.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},

    # Amazon / AWS
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.it", "amazon.es"},
    "aws": {"amazonaws.com", "aws.amazon.com"},

    # marketplaces
    "ebay": {"ebay.com", "ebay.co.uk", "ebay.de"},
    "aliexpress": {"aliexpress.com"},
    "etsy": {"etsy.com"},

    # Social / comms
    "linkedin": {"linkedin.com"},
    "whatsapp": {"whatsapp.com"},
    "telegram": {"telegram.org"},
    "discord": {"discord.com", "discordapp.com"},
    "zoom": {"zoom.us"},

    # Developer / infra
    "github": {"github.com"},
    "gitlab": {"gitlab.com"},
    "atlassian": {"atlassian.com", "jira.com"},
    "cloudflare": {"cloudflare.com"},
    "sendgrid": {"sendgrid.com"},
    "mailchimp": {"mailchimp.com"},

    # Common “legit content” domains you might see in newsletters
    "cnn": {"cnn.com"},
    "wikipedia": {"wikipedia.org"},
    "nytimes": {"nytimes.com"},
    "bbc": {"bbc.co.uk", "bbc.com"},
}