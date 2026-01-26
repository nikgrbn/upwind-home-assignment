from pathlib import Path

# Base directory relative to this file
BASE_DIR = Path(__file__).resolve().parent

DB_FILENAME = "users.db"
DB_PATH = BASE_DIR / DB_FILENAME

# Seed Data (In reality password is hashed!!!)
SEED_USERS = [
    ("admin", "SuperSecretAdminPass", "admin"),
    ("alice", "alice123", "user"),
    ("bob", "bob123", "user"),
]