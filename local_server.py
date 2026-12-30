"""Private loopback server owned by the desktop process."""
import os
import sys
import threading
from waitress import create_server
from flaskserver2 import app
from flask import request, abort
from secrets import compare_digest

token = sys.stdin.readline().strip()
if not token:
    raise SystemExit(1)


@app.before_request
def desktop_only():
    if not compare_digest(request.headers.get("X-Vault-Client", ""), token):
        abort(403)


server = create_server(app, host="127.0.0.1", port=0)
print(server.effective_port, flush=True)


def watch_parent():
    sys.stdin.read()
    os._exit(0)


threading.Thread(target=watch_parent, daemon=True).start()
server.run()
