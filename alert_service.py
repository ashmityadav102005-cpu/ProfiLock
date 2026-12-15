"""Run the persistent WhatsApp outbox and the Meta webhook listener."""

import argparse
import logging

import uvicorn

from profilock_alerts.config import Settings
from profilock_alerts.store import AlertStore
from profilock_alerts.webhook import create_app
from profilock_alerts.whatsapp import AlertWorker, GraphClient


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8000, type=int)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        settings = Settings.from_env()
    except ValueError as exc:
        parser.error(str(exc))
    if settings.meta_errors:
        parser.error("Missing or invalid variables: " + ", ".join(settings.meta_errors))
    store = AlertStore(settings)
    store.initialize()
    client = GraphClient(settings.meta) if settings.meta else None
    app = create_app(store, settings.meta, AlertWorker(store, client))
    uvicorn.run(app, host=args.host, port=args.port, access_log=False, proxy_headers=False)


if __name__ == "__main__":
    main()
