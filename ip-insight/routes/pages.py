"""HTML page routes for IP Insight."""

from __future__ import annotations

from flask import Blueprint, render_template

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
def index():
    """Render the single IP lookup and interactive map page."""
    return render_template("index.html", active_page="index")


@pages_bp.route("/history")
def history():
    """Render the lookup history search and management page."""
    return render_template("history.html", active_page="history")


@pages_bp.route("/bulk")
def bulk():
    """Render the bulk IP upload and results page."""
    return render_template("bulk.html", active_page="bulk")


@pages_bp.route("/dashboard")
def dashboard():
    """Render the analytics dashboard page."""
    return render_template("dashboard.html", active_page="dashboard")
