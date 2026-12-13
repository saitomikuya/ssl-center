"""Exercise a temporary, loopback-only service. No live CA, SSH or DNS requests."""
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

with tempfile.TemporaryDirectory(prefix="ssl-ui-") as folder:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        address = "127.0.0.1:" + str(listener.getsockname()[1])
    origin = "http://" + address
    password = secrets.token_urlsafe(32)
    environment = dict(os.environ, DATA_DIR=folder, LISTEN_ADDR=address,
                       INIT_PASSWORD=password, INIT_FORCE_CHANGE="false", LOG_LEVEL="warn")
    server = subprocess.Popen([sys.argv[1]], env=environment)
    try:
        for _ in range(150):
            try:
                with urlopen(origin + "/api/v1/ready", timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                if server.poll() is not None:
                    raise RuntimeError("test server stopped")
                time.sleep(0.1)
        else:
            raise RuntimeError("test server not ready")
        with sqlite3.connect(Path(folder) / "app.db") as db:
            db.executescript("""
                INSERT INTO ca_accounts(name,provider,environment,email,directory_url,acme_key_enc,is_default)
                  VALUES('Test CA','letsencrypt','staging','smoke@example.test','https://ca.example.test/directory','',1);
                INSERT INTO hosts(name,host) VALUES('Server 2','server2.example.test');
                UPDATE hosts SET caddy_enabled=1;
            """)
        subprocess.run(["node", str(Path(__file__).with_name("browser-smoke.cjs"))],
                       env=dict(os.environ, TEST_URL=origin, TEST_PASSWORD=password), check=True, timeout=120)
    finally:
        server.terminate()
        server.wait(timeout=20)
