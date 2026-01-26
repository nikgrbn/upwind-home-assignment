import logging
from typing import Literal

from .models import AuthResult
from .vulnerable_backend import VulnerableAuthBackend
from .secure_backend import SecureAuthBackend

logger = logging.getLogger(__name__)

class AuthManager:
    """Delegates authentication requests to the appropriate strategy."""
    
    def __init__(self):
        self.vulnerable_strategy = VulnerableAuthBackend()
        self.secure_strategy = SecureAuthBackend()
        logger.info("AuthManager initialized with Vulnerable and Secure backends.")

    def login(self, username: str, password: str,
               mode: Literal["vulnerable", "secure"]) -> AuthResult:
        
        if mode == "vulnerable":
            logger.info(f"Processing VULNERABLE login attempt for user: {username}")
            return self.vulnerable_strategy.login(username, password)
            
        elif mode == "secure":
            logger.info(f"Processing SECURE login attempt for user: {username}")
            return self.secure_strategy.login(username, password)
            
        else:
            raise ValueError(f"Invalid auth mode: {mode}")

# Singleton instance for easy import/use
auth_manager = AuthManager()