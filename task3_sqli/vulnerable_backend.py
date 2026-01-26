import time
import logging
import sqlite3
from typing import Optional

from .database import get_db_connection
from .models import AuthResult, User, QueryLog

logger = logging.getLogger(__name__)

class VulnerableAuthBackend:
    def login(self, username: str, password: str) -> AuthResult:
        start_time = time.perf_counter()
        
        # VULNERABILITY: Manually constructed SQL string
        raw_query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        matched_user: Optional[User] = None
        error_msg: Optional[str] = None
        rows_found = 0
        rows_modified = 0

        try:
            before = conn.total_changes # For tracking modifications
            
            # Execute the string directly.
            cursor.execute(raw_query)

            # Count total rows fetched
            rows = cursor.fetchall()
            rows_found = len(rows)
            row = rows[0] if rows else None

            after = conn.total_changes
            rows_modified = after - before # 0 for SELECT, but just in case...
            if row:
                matched_user = User(
                    id=row['id'], 
                    username=row['username'], 
                    role=row['role']
                )
                            
        except sqlite3.Error as e:
            # Catch the error and pass to the result
            error_msg = str(e)
            logger.error(f"Vulnerable Backend DB Error: {e}")
        finally:
            conn.close()
            
        duration = (time.perf_counter() - start_time) * 1000

        # Log the raw query and its outcome
        query_log = QueryLog(
            statement=raw_query,
            strategy="concat",
            parameters=None,
            rows_returned=rows_found,
            rows_modified=rows_modified
        )

        return AuthResult(
            success=(matched_user is not None),
            input_username=username,
            duration_ms=duration,
            matched_user=matched_user,
            error=error_msg,
            query_log=query_log
        )