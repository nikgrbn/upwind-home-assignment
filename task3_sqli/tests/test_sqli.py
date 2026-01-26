import pytest
import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from database import init_db, get_db_connection
from auth_manager import auth_manager

@pytest.fixture(scope="module", autouse=True)
def setup_database():
    # Initialize fresh DB
    init_db()
    yield

def test_vulnerable_login_success():
    """Test valid login on vulnerable backend."""
    result = auth_manager.login("admin", "SuperSecretAdminPass", mode="vulnerable")
    assert result.success is True
    assert result.matched_user.username == "admin"
    assert result.query_log.strategy == "concat"

def test_vulnerable_sqli_bypass():
    """
    The 'Money Shot': Proving the SQL injection works.
    We use a tautology ' OR '1'='1 to bypass the password check.
    """
    # The -- comments out the rest of the query (the password check)
    # Note: In SQLite, -- is the comment syntax.
    payload = "admin' OR '1'='1" 
    
    result = auth_manager.login(payload, "wrong_password", mode="vulnerable")
    
    assert result.success is True
    assert result.matched_user.username is not None
    # Verify the rows_modified logic you added (should be 0 for select, but row count > 0)
    assert result.query_log.rows_returned >= 1
    assert "OR '1'='1" in result.query_log.statement

def test_secure_login_success():
    """Test valid login on secure backend."""
    result = auth_manager.login("admin", "SuperSecretAdminPass", mode="secure")
    assert result.success is True
    assert result.query_log.strategy == "parameterized"

def test_secure_sqli_prevention():
    """
    Proving the mitigation works.
    The exact same payload that broke the vulnerable backend should fail here.
    """
    payload = "admin' OR '1'='1"
    
    result = auth_manager.login(payload, "wrong_password", mode="secure")
    
    # Should FAIL because it treats the payload as a literal username string
    assert result.success is False
    assert result.matched_user is None
    # The statement in log should be the template '?', not the payload
    assert "?" in result.query_log.statement
    assert "OR '1'='1" not in result.query_log.statement

if __name__ == "__main__":
    sys.exit(pytest.main(["-v", __file__]))