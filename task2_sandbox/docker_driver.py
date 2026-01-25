#Low-level Docker interactions (The "Infrastructure")
import docker
import tarfile
import io
import os
import time
import logging

# Configure logger
logger = logging.getLogger(__name__)

class DockerSandbox:
    def __init__(self, image="python:3.9-slim", timeout=10):
        self.client = docker.from_env() 
        self.image = image
        self.timeout = timeout
        self.container = None


    def __enter__(self):
        """Create container from image"""
        try:
            self.container = self.client.containers.run(
                self.image,
                command="sleep infinity", # Keep container running
                detach=True,
                tty=False,  # TTY not needed for automated sandbox
                mem_limit="128m",  # Limit RAM
                pids_limit=50,     # Prevent fork bombs
                network_disabled=False # Allow network to see if it calls home
            )
            # Create a sandbox directory
            self.container.exec_run("mkdir -p /sandbox")
            return self 
        except Exception as e:
            logger.error(f"Failed to start sandbox: {e}")
            raise


    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.container:
            try:
                self.container.kill()
                self.container.remove()
            except Exception as e:
                logger.warning(f"Error cleaning up container: {e}")


    def execute_file(self, file_content, filename):
        safe_filename = os.path.basename(filename)
        
        # Inject file into isolated /sandbox directory
        self._copy_to_container(file_content, safe_filename)
        
        # Linux 'timeout' command captures stdout/stderr immediately and handles the kill signals.
        # list of strings as command to avoid command injection.
        cmd = ["timeout", f"{self.timeout}s", "python", "-u", f"/sandbox/{safe_filename}"]
        exit_code, output = self.container.exec_run(cmd)
        
        # Return logs and filesystem changes
        changes = self.container.diff() or []
        changes = [c for c in changes if c.get("Path", "").startswith("/sandbox")] # Filter to only /sandbox changes
        return {
            # Decode with replacement for non-UTF8
            "logs": output.decode("utf-8", errors="replace") if isinstance(output, (bytes, bytearray)) else str(output),

            "fs_changes": changes,
            "exit_code": exit_code,
            "timed_out": exit_code == 124
        }


    def _copy_to_container(self, content, filename):
        """Build a tar archive in-memory and copy to container."""
        # Ensure bytes
        if isinstance(content, str):
            content = content.encode('utf-8')

        tar_stream = io.BytesIO()
        with tarfile.open(fileobj=tar_stream, mode='w') as tar:
            tar_info = tarfile.TarInfo(name=f"sandbox/{filename}") # Fix Issue #4
            tar_info.size = len(content)
            tar_info.mtime = time.time()
            tar.addfile(tar_info, io.BytesIO(content))
        
        tar_stream.seek(0)
        self.container.put_archive(path="/", data=tar_stream)