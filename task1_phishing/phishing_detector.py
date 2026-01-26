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
        
        return {
            "is_phishing": self.score >= phishing_config.THRESHOLD,
            "score": self.score,
            "indicators": self.indicators
        }


    def _combine_email_content(self) -> str:
        """Combines Subject and Payload into raw string."""
        subject = self.parsed_email.get("Subject", "")
        
        # Get payload simply. If it's multipart, this might be a list, 
        # so we convert to string to be safe.
        payload = self.parsed_email.get_payload()
        body = str(payload)
        
        return f"{subject} {body}".lower()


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
        for pattern in phishing_config.KEYWORDS:
            if re.search(pattern, text):
                self._add_points(
                    "URGENT_LANGUAGE", 
                    phishing_config.WEIGHTS["URGENT_LANGUAGE"], 
                    f"Urgent language detected: '{pattern.replace(r'\\b', '')}'"
                )


    def _check_urls(self, text: str):
        """Extracts URLs and analyzes them."""
        tokens = text.split()
        # Simple URL extraction based on prefixes
        urls = [t.strip(".,;:\"'<>()[]") for t in tokens if t.startswith(("http", "www."))]
        
        for url in urls:
            # Normalize URL
            if url.startswith("www."):
                url = "http://" + url
                
            points, reason = self._analyze_single_url(url)
            if points > 0:
                self._add_points("URL_CHECKS", points, reason)


    def _analyze_single_url(self, url: str) -> Tuple[int, str]:
        """Analyzes a single URL for IPs and suspicious TLDs."""
        parsed = urlparse(url)
        domain = parsed.hostname
        
        # Skip if urlparse couldn't find a domain
        if not domain: 
            return (0, "")

        # Check IP in URL
        try:
            ipaddress.ip_address(domain)
            return (phishing_config.WEIGHTS["IP_IN_URL"], f"URL to IP address: {domain}")
        except ValueError:
            # Not an IP -> continue
            pass 

        # Check suspicious TLD
        # (e.g. "evil.xyz" -> "xyz")
        if '.' in domain:
            tld = "." + domain.split('.')[-1]
            if tld in phishing_config.SUSPICIOUS_TLDS:
                return (phishing_config.WEIGHTS["SUSPICIOUS_TLD"], f"Suspicious TLD: {tld}")

        return (0, "")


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