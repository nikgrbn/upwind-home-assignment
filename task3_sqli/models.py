from dataclasses import dataclass, field, asdict
from typing import Optional, Dict, Any, Literal
from datetime import datetime

@dataclass
class User:
    id: int
    username: str
    role: str = "user"  # 'admin' / 'user'

    def to_dict(self):
        return asdict(self)

@dataclass
class QueryLog:
    """Runtime log trace of SQL query execution."""
    statement: str
    strategy: Literal["concat", "parameterized"]
    parameters: Optional[Any] = None  # None for concat, Tuple for parameterized
    rows_returned: int = 0
    rows_modified: int = 0
    
    def to_dict(self):
        # Convert tuple params to list for JSON serialization if necessary
        params = self.parameters
        if isinstance(params, tuple):
            params = list(params)
            
        return {
            "statement": self.statement,
            "strategy": self.strategy,
            "parameters": params,
            "rows_returned": self.rows_returned,
            "rows_modified": self.rows_modified
        }

@dataclass
class AuthResult:
    """The outcome of the authentication attempt."""
    success: bool
    input_username: str
    timestamp: datetime = field(default_factory=datetime.now)
    duration_ms: float = 0.0
    
    # Context
    matched_user: Optional[User] = None
    error: Optional[str] = None
    
    # The trace
    query_log: Optional[QueryLog] = None

    def to_dict(self):
        return {
            "success": self.success,
            "input_username": self.input_username,
            "timestamp": self.timestamp.isoformat(),
            "duration_ms": round(self.duration_ms, 2), # 2 decimal places
            "matched_user": self.matched_user.to_dict() if self.matched_user else None,
            "error": self.error,
            "query_log": self.query_log.to_dict() if self.query_log else None
        }