import argparse
import json
import sys
import logging
from typing import Any, Dict

from auth_manager import auth_manager
from models import AuthResult

logging.basicConfig(level=logging.ERROR)

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="SQL Injection Vulnerability Tester")
    
    # Inputs for login
    p.add_argument("username", help="The username input (or SQL payload)")
    p.add_argument("password", help="The password input")
    
    # Choosing the architecture
    p.add_argument("--mode", choices=("vulnerable", "secure"), default="vulnerable",
                   help="Which backend implementation to use (default: vulnerable)")
    
    p.add_argument("--format", choices=("text", "json"), default="text",
                   help="Output format (default: text)")
    return p.parse_args()

def print_text_report(result: AuthResult, mode: str) -> None:
    verdict = "LOGIN SUCCESS" if result.success else "LOGIN FAILED"
    user_role = result.matched_user.role if result.matched_user else "N/A"
    
    print("========================================")
    print(" SQL INJECTION AUDIT REPORT")
    print("========================================")
    print(f" Mode:         {mode.upper()}")
    print(f" Input User:   {result.input_username}")
    print(f" Verdict:      {verdict}")
    print(f" User Role:    {user_role}")
    print(f" Duration:     {result.duration_ms:.2f}ms")
    print("----------------------------------------")

    if result.query_log:
        q = result.query_log
        print(" [OBSERVABILITY TRACE]")
        print(f" Strategy:     {q.strategy}")
        print(f" Blast Radius: {q.rows_returned} rows returned / {q.rows_modified} modified")
        print("-" * 40)
        
        # Highlight the difference clearly
        if q.strategy == "concat":
            print(f" GENERATED SQL (DANGEROUS):")
            print(f" {q.statement}")
        else:
            print(f" QUERY TEMPLATE (SAFE):")
            print(f" {q.statement}")
            print(f" PARAMS: {q.parameters}")
            
    if result.error:
        print("----------------------------------------")
        print(f" ERROR: {result.error}")
        
    print("========================================")

def main() -> int:
    args = parse_args()
    
    try:
        result = auth_manager.login(
            username=args.username,
            password=args.password,
            mode=args.mode
        )
        
        if args.format == "json":
            # AuthResult has a helper .to_dict() method we created earlier
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print_text_report(result, args.mode)

        return 0
        
    except Exception as e:
        print(f"Critical Error during execution: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())