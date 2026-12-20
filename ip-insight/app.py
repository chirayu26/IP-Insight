"""Flask application factory and entry point for IP Insight."""

from __future__ import annotations

import os
from typing import Any, Mapping

from flask import Flask, jsonify, request

from config import Config
from database.db import close_db, init_db
from routes.api import SlidingWindowRateLimiter, api_bp
from routes.pages import pages_bp
from services.bulk_jobs import BulkJobManager
from services.feeds import FeedStore


def create_app(test_config: Mapping[str, Any] | None = None) -> Flask:
    """Create and configure the IP Insight Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    app.extensions["rate_limiter"] = SlidingWindowRateLimiter(window_seconds=60)
    app.extensions["bulk_jobs"] = BulkJobManager(app)
    app.extensions["feed_store"] = FeedStore(timeout=float(app.config["REQUEST_TIMEOUT_SECONDS"]))
    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db(app.config["DATABASE_PATH"])

    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    _register_error_handlers(app)
    return app


def _register_error_handlers(app: Flask) -> None:
    """Return consistent JSON error responses for /api/* routes."""

    @app.errorhandler(404)
    def handle_not_found(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Requested API endpoint was not found."}), 404
        return error

    @app.errorhandler(405)
    def handle_method_not_allowed(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "HTTP method not allowed for this endpoint."}), 405
        return error

    @app.errorhandler(413)
    def handle_payload_too_large(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Uploaded file exceeds the 2 MB size limit."}), 413
        return error

    @app.errorhandler(500)
    def handle_internal_error(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "An unexpected internal server error occurred."}), 500
        return error


app = create_app()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=port, debug=debug)
