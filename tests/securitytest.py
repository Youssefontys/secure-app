# Security test of the whole app against the local stack, one file per topic (see TESTS), each with the normal flow,
# the attack and its mitigation (MIT-..). Empties the tables users and auth_throttle, so it only runs with --wipe:
#
#     python scripts/deployment.py local
#     python tests/securitytest.py --wipe                all tests
#     python tests/securitytest.py --wipe bruteforce     only bruteforcetest.py; more names are allowed too
#
# Asks nothing. Only the standard library and docker compose; works on Windows and Linux. Exit 1 if a check fails.
USAGE = (
    "Empties the tables users and auth_throttle, so it only runs with --wipe:\n"
    "    python scripts/deployment.py local\n"
    "    python tests/securitytest.py --wipe                all tests\n"
    "    python tests/securitytest.py --wipe bruteforce     only bruteforcetest.py; more names are allowed too"
)
import base64
import hashlib
import hmac
import http.cookiejar
import importlib
import json
import os
import re
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

# The same module as __main__ and as securitytest, so the tests share one list of results.
sys.modules.setdefault("securitytest", sys.modules[__name__])
TESTS = ("twofactor", "password", "bruteforce", "note", "encryption", "appsec", "logging")
# A readable banner per file, printed above its checks.
TOPICS = {
    "twofactor": "AUTHENTICATION",
    "password": "PASSWORD STORAGE",
    "bruteforce": "BRUTE FORCE PROTECTION",
    "note": "NOTES",
    "encryption": "ENCRYPTION",
    "appsec": "APPLICATION SECURITY",
    "logging": "LOGGING AND MONITORING",
}

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B = "http://127.0.0.1:5000"
# Only the log of this run counts; an earlier run deliberately records an error (fail safely).
STARTED = str(int(time.time()))
# Test passwords for the local stack, long enough for the strength rule (MIT-13).
PW, PW2 = "security-test-password", "security-test-password-2"
# Five wrong attempts are allowed, the sixth is refused, and then 15 minutes of waiting (MIT-06, MIT-10).
LOCKED = ([400] * 5 + [429], "900")
# Every result, and every secret a test sees: those are never printed, and must not be in the log at the end.
results, secrets_seen = [], []
# The tests register far more than 10 accounts, so only the limit test counts registrations (MIT-30).
count_registrations, register_key = False, None
# True if all tests run; only then can the log contain every kind of event.
full = False
# The number of the file that runs now and of its last section: 0 is this file, 1 the first file that runs, and so on.
number = [0, 0]


def compose(*args):
    # A docker compose command in the repo, with the output as text.
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, cwd=REPO, check=False)


def in_app(src, *env, run=("python", "-c")):
    # Python in the container of the app, with the environment of the app, plus NAME=value if given.
    return compose("exec", "-T", *(a for e in env for a in ("-e", e)), "app", *run, src)


def sql(q):
    return compose("exec", "-T", "db", "psql", "-U", "notes_owner", "-d", "notes", "-tAc", q).stdout.strip()


def unlock():
    # All counters and lockouts gone, so the next trial starts clean.
    sql("DELETE FROM auth_throttle")


def client():
    # A browser of its own: its own cookie, and redirects not followed, so the Location can be seen.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)
    opener.jar = jar
    return opener


def csrf_of(c):
    # The CSRF token in the session cookie of this browser: signed, not encrypted, so readable.
    value = next((k.value for k in c.jar if k.name == "session"), "")
    if not value:
        return None
    payload = value.split(".")[1] if value.startswith(".") else value.split(".")[0]
    raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    return json.loads(zlib.decompress(raw) if value.startswith(".") else raw).get("csrf")


def registration_counter():
    # The key of the registration counter for the address the tests reach the app from: the gateway of Docker.
    global register_key
    if register_key is None:
        gw = subprocess.run(
            [
                "docker",
                "network",
                "inspect",
                f"{os.path.basename(REPO).lower()}_default",
                "--format",
                "{{(index .IPAM.Config 0).Gateway}}",
            ],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        register_key = in_app(
            f"import throttle; print(throttle.limit('register_ip', throttle.client_ip({gw!r})).key)"
        ).stdout.strip()
    return register_key


def req(c, path, data=None, csrf=True, consent=True, headers=None):
    # (status, body, headers) of a GET, or a POST if there is data. A POST gets the CSRF token, a registration the
    # ticked consent box (MIT-48) unless consent is False; headers adds what a browser would, such as Origin.
    if path == "/register" and data is not None and consent and "consent" not in data:
        data = {**data, "consent": "yes"}
    if path == "/register" and data is not None and not count_registrations:
        sql(f"DELETE FROM auth_throttle WHERE key = '{registration_counter()}'")
    if data is not None and csrf and "csrf_token" not in data:
        if not csrf_of(c):
            try:
                c.open(B + "/login")
            except urllib.error.HTTPError:
                pass
        data = {**data, "csrf_token": csrf_of(c) or ""}
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    try:
        r = c.open(urllib.request.Request(B + path, data=body, headers=headers or {}))
        return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace"), e.headers


def loc(r):
    return f"{r[0]} {r[2].get('Location') or ''}".strip()


def msg(body):
    # The first message (error or confirmation) on the page.
    m = re.search(r'class="(error|notice)">([^<]*)', body)
    return m.group(2) if m else "-"


def secret(body):
    # The TOTP secret on the setup page, without spaces.
    secrets_seen.append(s := re.search(r'class="secret">([A-Z2-7 ]+)<', body).group(1).replace(" ", ""))
    return s


def recovery(body):
    # The recovery code on the page, or "" if there is none.
    m = re.search(r'class="secret">([0-9a-f-]+)<', body)
    secrets_seen.extend(m.groups() if m else ())
    return m.group(1) if m else ""


def tries(rs):
    # The status codes of a series of attempts, and the Retry-After of the last one.
    return [r[0] for r in rs], rs[-1][2]["Retry-After"]


def together(fns):
    # Starts all functions at the same moment, each in a thread of its own, and returns the results.
    go, out = threading.Barrier(len(fns)), []
    threads = [threading.Thread(target=lambda f=f: (go.wait(), out.append(f()))) for f in fns]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


def section(title):
    # A heading above a group of checks, numbered after its file: 1.1, 1.2, and so on.
    number[1] += 1
    print(f"\n== {number[0]}.{number[1]} {title} ==")


def check(name, got, want):
    ok = want(got) if callable(want) else got == want
    results.append((name, ok))
    # Never a secret in the output: the log of a run in CI is public.
    shown = str(got)
    for s in secrets_seen:
        shown = shown.replace(s, "[secret]")
    print(f"{'ok  ' if ok else 'FAIL'} {name:58} {shown}")


def code(key, offset=0):
    # The TOTP code an authenticator app would show now (plus offset steps) (RFC 6238).
    mac = hmac.new(base64.b32decode(key), struct.pack(">Q", int(time.time() // 30) + offset), hashlib.sha1).digest()
    o = mac[-1] & 15
    return f"{(int.from_bytes(mac[o : o + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


def fresh(sec, u):
    # A code from a time step the app has not accepted for this account yet (totp_last_step); waits only if all three
    # allowed steps are used up.
    used = int(sql(f"SELECT coalesce(totp_last_step, 0) FROM users WHERE username = '{u}'") or 0)
    now = int(time.time() // 30)
    step = max(used + 1, now - 1)
    # The previous step only if the current one still lasts a while; otherwise the code is too old on arrival.
    if step == now - 1 and time.time() % 30 > 25:
        step = now
    while step > int(time.time() // 30) + 1:
        time.sleep(1)
    return code(sec, step - int(time.time() // 30))


def password_step(u, pw=PW):
    # A browser after the first step of logging in: the password is right, the code is still to come.
    c = client()
    req(c, "/login", {"username": u, "password": pw})
    return c


def login(u, sec, pw=PW):
    c = password_step(u, pw)
    req(c, "/login/2fa", {"code": fresh(sec, u)})
    return c


def account(u, pw=PW):
    # Registers, logs in and turns on two-step verification. Returns (session, secret, recovery code).
    req(client(), "/register", {"username": u, "password": pw})
    c = password_step(u, pw)
    sec = secret(req(c, "/account/2fa")[1])
    return c, sec, recovery(req(c, "/account/2fa", {"code": fresh(sec, u)})[1])


if __name__ == "__main__":
    chosen = [a for a in sys.argv[1:] if a != "--wipe"]
    if "--wipe" not in sys.argv:
        sys.exit(USAGE)
    if unknown := sorted(set(chosen) - set(TESTS)):
        sys.exit(f"Unknown test: {', '.join(unknown)}. Choose from: {', '.join(TESTS)}.")
    # Always in the order of TESTS: logging searches the log of the tests before it, and stops the database last.
    chosen = [t for t in TESTS if t in chosen] or list(TESTS)
    full = chosen == list(TESTS)
    # One blank line before a section, two before a test file and before the result: the files stand apart.
    print(
        "\n== 0. SECURITY TEST (securitytest.py) ==\nEmpties the tables users and auth_throttle, then runs:"
        + "".join(f"\n   {i}. {t}test.py" for i, t in enumerate(chosen, 1))
    )
    sql("DELETE FROM auth_throttle; DELETE FROM users;")
    for i, name in enumerate(chosen, 1):
        number[:] = [i, 0]
        print(f"\n\n== {number[0]}. TESTS FOR {TOPICS[name]} ({name}test.py) ==")
        began = time.monotonic()
        importlib.import_module(f"{name}test").run()
        print(f"\n   {name}test.py took {time.monotonic() - began:.0f} s")
    sql("DELETE FROM auth_throttle; DELETE FROM users;")
    fails = [n for n, ok in results if not ok]
    print("\n\n== RESULT ==")
    print(
        f"ALL GOOD: {len(results)} checks"
        if not fails
        else f"{len(fails)} of {len(results)} FAILED:" + "".join(f"\n   {n.strip()}" for n in fails)
    )
    sys.exit(1 if fails else 0)
