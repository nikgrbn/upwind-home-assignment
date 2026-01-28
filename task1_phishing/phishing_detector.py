import re
import email
import ipaddress
from email.utils import parseaddr
from urllib.parse import urlparse
from difflib import SequenceMatcher
from typing import Dict, List, Tuple
import phishing_config as phishing_config

class PhishingDetector:
    def __init__(self, raw_content: str):
        self.raw_content = raw_content
        
        # Parse raw email content into a Message object
        self.parsed_email = email.message_from_string(raw_content)

        self.score = 0
        self.indicators = []
        
        # Track category scores for capping
        self.category_scores = {k: 0 for k in phishing_config.CAPS}
    

    def analyze(self) -> Dict:
        """Runs all checks and returns a Python dictionary."""
        # We process the Subject + Body together as one block of text
        full_text = self._combine_email_content()

        self._check_urgency(full_text)
        self._check_urls(full_text)
        self._check_headers()
        self._check_brand_consistency(full_text)

        # Calculate Risk and Confidence
        risk, confidence = self._calculate_risk_assessment()

        return {
            "is_phishing": self.score >= phishing_config.THRESHOLD,
            "score": self.score,
            "risk_level": risk,
            "confidence": confidence,
            "indicators": self.indicators
        }


    def _combine_email_content(self) -> str:
        """Combines Subject and Payload into raw string."""
        subject = self.parsed_email.get("Subject", "")
        payload = self.parsed_email.get_payload()
        body = str(payload)
        return f"{subject} {body}".lower()


    def _calculate_risk_assessment(self) -> Tuple[str, int]:
        """Derives risk and confidence using config rules."""
        # Determine Risk Level dynamically, default to "Low" if nothing matches
        risk_label = phishing_config.RISK_MAPPING[-1]["label"]
        for level in phishing_config.RISK_MAPPING:
            required_score = level["threshold_multiplier"] * phishing_config.THRESHOLD
            
            if self.score >= required_score:
                risk_label = level["label"]
                break # Found the highest matching category
        
        # Determine Confidence % as distance from threshold
        distance = abs(self.score - phishing_config.THRESHOLD)
        confidence = (distance / phishing_config.THRESHOLD) * 100
            
        return risk_label, min(100, int(confidence))


    def _add_points(self, category: str, points: int, reason: str):
        """Adds points respecting the Caps defined in config."""
        if category in phishing_config.CAPS:
            cap = phishing_config.CAPS[category]
            current = self.category_scores[category]
            remaining = cap - current
            
            if remaining <= 0:
                return 
            
            # Add the min to not overexceed the cap
            points = min(points, remaining)
            self.category_scores[category] += points

        self.score += points
        self.indicators.append(reason)


    def _check_urgency(self, text: str):
        """Checks for urgent language keywords."""
        hits = 0
        for pattern in phishing_config.KEYWORDS:
            if re.search(pattern, text):
                hits += 1
                self._add_points(
                    "URGENT_LANGUAGE", 
                    phishing_config.WEIGHTS["URGENT_LANGUAGE"] * phishing_config.KEYWORDS_HIT_MULTIPLIER * hits, 
                    f"Urgent language detected: '{pattern.replace(r'\\b', '')}'"
                )


    def _check_urls(self, text: str):
        """Extracts URLs and analyzes them."""
        # split urls http/https or www. with regex
        url_pattern = r'(?:https?://|www\.)\S+'
        urls = re.findall(url_pattern, text)
        
        for url in urls:
            # Clean trailing punctuation often captured by regex in natural text
            url = url.strip(".,;:\"'<>()[]")
            
            # Normalize URL
            if url.startswith("www."):
                url = "http://" + url
                
            self._analyze_single_url(url)


    def _analyze_single_url(self, url: str):
        """Analyzes a single URL for IPs, Obfuscation, and suspicious TLDs."""
        try:
            parsed = urlparse(url)
        except Exception:
            return # Skip malformed URLs

        domain = parsed.hostname
        if not domain: 
            return

        # @ in domain -> probably obfuscation
        if '@' in parsed.netloc:
             self._add_points(
                "URL_OBFUSCATION", 
                phishing_config.WEIGHTS["URL_OBFUSCATION"], 
                f"URL Obfuscation detected (@ symbol in host): {url}"
            )

        # Punycode check (xn--)
        if "xn--" in domain:
            self._add_points(
                "URL_OBFUSCATION", 
                phishing_config.WEIGHTS["URL_OBFUSCATION"], 
                f"Punycode/Homoglyph domain detected: {domain}"
            )

        # Check IP in URL
        try:
            ipaddress.ip_address(domain)
            self._add_points(
                "URL_CHECKS",
                phishing_config.WEIGHTS["IP_IN_URL"], 
                f"URL to IP address: {domain}"
            )
            return # If it's an IP, we don't check TLD
        except ValueError:
            pass 

        # Check suspicious TLD
        if '.' in domain:
            tld = "." + domain.split('.')[-1]
            if tld in phishing_config.SUSPICIOUS_TLDS:
                self._add_points(
                    "URL_CHECKS",
                    phishing_config.WEIGHTS["SUSPICIOUS_TLD"], 
                    f"Suspicious TLD: {tld}"
                )


    def _check_headers(self):
        """Analyzes email headers for spoofing indicators."""
        # parseaddr cleans up "Name <email>" format
        _, from_addr = parseaddr(self.parsed_email.get("From", ""))
        _, reply_to = parseaddr(self.parsed_email.get("Reply-To", ""))
        
        from_addr = from_addr.lower()
        reply_to = reply_to.lower()

        # If 'Reply-To' and 'From' fields mismatch
        if (reply_to and from_addr) and (reply_to != from_addr):
            self._add_points(
                "REPLY_TO_MISMATCH",
                phishing_config.WEIGHTS["REPLY_TO_MISMATCH"],
                f"Reply-To ({reply_to}) mismatch with From ({from_addr})"
            )

        # Check brand spoofing
        if "@" in from_addr:
            sender_domain = from_addr.split("@")[-1]
            
            for brand, allowed_domains in phishing_config.TRUSTED_DOMAINS.items():
                
                # Contains brand name but doesn't end with trusted domain
                if brand in sender_domain:
                    is_legit = any(sender_domain.endswith(allowed) for allowed in allowed_domains)
                    if not is_legit:
                         self._add_points(
                            "SPOOFED_SENDER",
                            phishing_config.WEIGHTS["SPOOFED_SENDER"],
                            f"Spoofing detected: {sender_domain} mimics {brand}"
                         )
                    continue # If we matched the brand name, don't check for typosquatting
                
                # Typosquatting (paypa1.com, g0ogle.com)
                # strip the TLD to compare root domains
                domain_root = sender_domain.split('.')[0]
                similarity = SequenceMatcher(None, domain_root, brand).ratio()
                
                # If similarity exceeds threshold, flag it
                if similarity > phishing_config.DOMAIN_SIMILARITY_THRESHOLD:
                    self._add_points(
                        "SPOOFED_SENDER",
                        phishing_config.WEIGHTS["SPOOFED_SENDER"],
                        f"Typosquatting detected: {sender_domain} looks like {brand} ({similarity:.2f})"
                    )


    def _check_brand_consistency(self, text: str):
        """Checks if brand mentioned but NOT sent from a trusted domain"""
        _, from_addr = parseaddr(self.parsed_email.get("From", ""))
        sender_domain = from_addr.split("@")[-1].lower()

        for brand, trusted_domains in phishing_config.TRUSTED_DOMAINS.items():
            # If the email explicitly mentions the brand
            if brand in text:
                
                # Check if the sender is authorized over trusted domains
                is_authorized = any(sender_domain.endswith(trusted) for trusted in trusted_domains)
                
                if not is_authorized:
                    self._add_points(
                        "BRAND_CHECK",
                        phishing_config.WEIGHTS["BRAND_MISMATCH"],
                        f"Brand Mismatch: Content mentions '{brand}' but sender is '{sender_domain}'"
                    )
                    return # Stop to avoid double counting