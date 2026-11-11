"""Run the local assessment web application on the loopback interface."""
from __future__ import annotations

import os

from webguard_engine.web import create_app

app = create_app()


if __name__ == "__main__":
    host = os.environ.get("APP_HOST", "127.0.0.1")
    port = int(os.environ.get("APP_PORT", "5000"))
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
