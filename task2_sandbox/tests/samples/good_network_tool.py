"""
1. Uses 'socket' keyword )
2. Writes .log file  
3. Exits clean (0)
"""
import socket
import sys

def check_hostname():
    # This prints 'socket' which might trigger our keyword filter
    print(f"My hostname is: {socket.gethostname()}")
    print("Network check complete.")

def write_log():
    with open("/sandbox/app.log", "w") as f:
        f.write("Application finished successfully.")

if __name__ == "__main__":
    check_hostname()
    write_log()
    sys.exit(0)