# CSRF token per session (MIT-20): every form sends it along, and another site does not know it.

import hmac
import secrets

import events
from flask import render_template, request, session

# What the visitor sees if the token is missing or wrong.
REFUSED = "This form did not come from this site, or the page was too old. Reload the page and try again."


# The token of this session; the templates put it in every form.
def token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


# Every POST without the right token is refused, even if the browser sends the cookie along.
def check():
    if request.endpoint == "static":
        return None
    expected = token()
    if request.method == "POST":
        # Fetch Metadata first: a modern browser says itself where a request comes from; otherwise Origin. With
        # neither, it is not a browser cross-site, and the token decides.
        site = request.headers.get("Sec-Fetch-Site")
        origin = request.headers.get("Origin")
        cross_site = site == "cross-site" or (
            site is None and origin is not None and origin != request.url_root.rstrip("/")
        )
        if cross_site or not hmac.compare_digest(request.form.get("csrf_token", "").encode(), expected.encode()):
            events.event("csrf_refused", endpoint=request.endpoint)
            return render_template("error.html", code=400, message=REFUSED), 400
    return None
