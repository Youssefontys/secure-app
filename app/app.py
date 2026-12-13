# Creates the Flask app and attaches auth, account and notes to it.

import os
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import account
import auth
import csrf
import notes
import passwords
from flask import Flask, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from db import TIMEZONE


# Configuration is input too: only a known value, otherwise the app does not start (MIT-23).
def setting(name, default, allowed):
    value = os.environ.get(name, default)
    if value not in allowed:
        raise RuntimeError(f"{name} must be {' or '.join(allowed)}, not {value!r}.")
    return value


# The website (HTML templates and static files) is in web/, apart from the code.
app = Flask(__name__, template_folder="web/templates", static_folder="web/static")
# Flask signs the session cookie with this key.
app.secret_key = os.environ["FLASK_SECRET_KEY"]
if len(app.secret_key) < 32:
    raise RuntimeError("FLASK_SECRET_KEY must be at least 32 characters.")
# On Azure: the real client address behind the one proxy of Container Apps. Locally 0.
# Only 0 or 1: with -1 or 2 an attacker picks their own address and gets around the limits.
if setting("TRUSTED_PROXIES", "0", ("0", "1")) == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
# Safe by default: the session cookie only over HTTPS. Locally, on HTTP, compose.yaml turns this off.
app.config["SESSION_COOKIE_SECURE"] = setting("HTTPS_ONLY", "1", ("0", "1")) == "1"
# __Host-: only over HTTPS, without Domain, with Path=/, so no other site can set it. That matters on Azure: any app on
# azurecontainerapps.io may set cookies for all of it. Locally, on HTTP, the prefix is not allowed: the plain name.
app.config["SESSION_COOKIE_NAME"] = "__Host-session" if app.config["SESSION_COOKIE_SECURE"] else "session"
# Not sent with a form from another site; the CSRF token is the second layer.
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Flask refuses an older signature (MIT-29). The real limits are in auth.py (30 minutes idle, 8 hours); this is a
# second lock.
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
# The largest form is a note of 250 characters; more is refused before it is read.
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

# Before the user is loaded, so an expired session simply goes to the login page (MIT-20).
app.before_request(csrf.check)
for blueprint in (auth.bp, account.bp, notes.bp):
    app.register_blueprint(blueprint)
app.jinja_env.globals.update(
    TITLE_MAX=notes.TITLE_MAX,
    BODY_MAX=notes.BODY_MAX,
    NOTES_MAX=notes.NOTES_MAX,
    PASSWORD_MIN=passwords.PASSWORD_MIN,
    PASSWORD_MAX=passwords.PASSWORD_MAX,
    csrf_token=csrf.token,
)


# Only own files and no inline script: a second layer against XSS; no frame on another site.
CSP = "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
# No camera, microphone, location, payment or USB: the app uses none of them, so a script that got in cannot either.
PERMISSIONS = "camera=(), geolocation=(), microphone=(), payment=(), usb=()"
# The checks after a deployment look for exactly this (site_problems in scripts/deploy_azure.py, and CD-azure.yml).
HSTS = "max-age=63072000; includeSubDomains"


# On every response, error pages too (MIT-21). HSTS only over HTTPS, otherwise the browser remembers it wrongly.
@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = PERMISSIONS
    # Site isolation against Spectre: no window or resource shared with another site. The app only loads
    # its own files (the CSP), so require-corp blocks nothing it needs.
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    # No page in a browser or proxy cache: after logging out, Back shows nothing (MIT-28), and the secret and
    # recovery code are kept nowhere (MIT-08, MIT-11). Static files may be cached.
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    # Two years, as the OWASP HSTS Cheat Sheet advises, and includeSubDomains: a subdomain of this address is then
    # HTTPS-only in the browser too.
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = HSTS
    # Gunicorn only adds its own Server header when the app did not already set one: measured without
    # this line, every response said "gunicorn", telling an attacker which tooling to aim.
    response.headers["Server"] = ""
    return response


# Short messages for the errors a visitor can cause; 413 comes before the request is read (MIT-22).
HTTP_MESSAGES = {404: "This page does not exist.", 405: "That is not possible here.", 413: "This request is too large."}


# Status and headers (such as Allow on 405) stay; only the page becomes the own error page.
@app.errorhandler(HTTPException)
def http_error(error):
    response = error.get_response()
    response.set_data(
        render_template("error.html", code=error.code, message=HTTP_MESSAGES.get(error.code, "That did not work."))
    )
    return response


# Fail safely (MIT-25): the visitor sees no details, the log does. %r, so a line break
# in the URL does not make a false log line (log injection).
@app.errorhandler(Exception)
def unexpected_error(error):
    app.logger.exception("Unexpected error at %s %r", request.method, request.path)
    return render_template("error.html", code=500, message="Something went wrong. Please try again later."), 500


@app.template_filter("date")
def format_date(value, with_time=True):
    return value.strftime("%d-%m-%Y %H:%M" if with_time else "%d-%m-%Y")


# Per block of six hours, in Dutch time.
@app.template_global()
def greeting():
    return ("Hello", "Good morning", "Good afternoon", "Good evening")[datetime.now(ZoneInfo(TIMEZONE)).hour // 6]
