"""Lethean — a local-first, on-device social media cleanup tool.

Everything runs in one process: FastAPI control panel + platform connectors +
SQLite storage. Your credentials and content never leave this machine.
"""

__version__ = "1.11.0"

# Single source for the app-identifying User-Agent (F-031: hand-kept brand
# strings went stale — "Lethean/1.x" shipped while the app was already 1.11).
# Every outbound request that identifies the app uses this one constant.
LETHEAN_UA = (f"Lethean/{__version__} "
              "(local privacy suite; https://github.com/mydarkthawts/Lethean)")

# Single defining default-port constant (owner pick 2026-12-24: 4040 —
# "404 twice: not found, twice"; 8787 collided with wrangler dev, RStudio
# Server and local AI proxies). Every default derives from this one place:
# run.py, lethean/cli.py, server.py and platforms/base.py redirect_base().
DEFAULT_PORT = 4040


