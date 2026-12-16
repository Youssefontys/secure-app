# Deploys the app: locally with Docker Compose, or on Azure with Terraform (terraform/), and undoes that again.
# Usage: python scripts/deployment.py          asks everything
#        python scripts/deployment.py local    locally; without a terminal (as in CI) without questions
#        python scripts/deployment.py azure    the state storage (once), the image from GitHub, and Terraform
#        python scripts/deployment.py undo     everything gone again, on Azure and locally; asks per step
# Each target has a file of its own; what they share is here. Works on Windows and Linux: no shell, only argument lists.

import itertools
import math
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

# The same module as __main__ and as deployment, so the targets share one INTERACTIVE.
sys.modules.setdefault("deployment", sys.modules[__name__])

# Emoji also in a pipe or file: Python before 3.15 writes cp1252 there on Windows.
for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8")

REPO = Path(__file__).resolve().parent.parent
ENV = REPO / ".env"
# These secrets must be in .env; if one is missing or empty, deploy_local.py creates it.
SECRETS = ("POSTGRES_PASSWORD", "APP_DB_PASSWORD", "FLASK_SECRET_KEY", "DATA_ENCRYPTION_KEY")
# What must be on the machine per target, and what for.
NEEDS = {
    "local": [("docker", "Docker with Compose v2, for the containers")],
    "azure": [
        ("az", "the Azure CLI, to sign in and set up the Terraform state"),
        ("terraform", "Terraform 1.11 or newer, for the resources"),
        ("git", "Git, to find the image GitHub built from your app/"),
    ],
}
# Without a terminal no questions, only defaults. ask() turns it off on EOF: read it as deployment.INTERACTIVE.
INTERACTIVE = sys.stdin.isatty()

# The output of every script has one shape: a heading with an emoji, and under it indented lines, ✅ for what is done
# or answered, ⚠️ for what needs attention, plain text for what belongs to it; 🛑 only when it stops on an error.
INDENT = "   "
# A spinner while waiting, and an answered question replaced by its ✅ line, only in a real terminal: in a pipe or a
# log (CI) plain lines. Windows consoles understand those control codes only once asked.
FANCY = sys.stdout.isatty()
if FANCY and os.name == "nt":
    import ctypes

    _kernel = ctypes.windll.kernel32
    _handle, _mode = _kernel.GetStdHandle(-11), ctypes.c_uint32()
    FANCY = bool(
        _kernel.GetConsoleMode(_handle, ctypes.byref(_mode)) and _kernel.SetConsoleMode(_handle, _mode.value | 4)
    )


# A line under a heading with a mark; the lines after the first are indented under its text.
def _item(mark, text):
    first, *rest = str(text).split("\n")
    print(f"{INDENT}{mark} {first}" + "".join(f"\n{INDENT}   {line}" for line in rest))


def heading(text):
    print(f"\n{text}")


def ok(text):
    _item("✅", text)


def warn(text):
    _item("⚠️ ", text)


def info(text):
    _item("  ", text)


# Stops with the message; the lines after the first are indented under it, like the hints of what to do.
def stop(message):
    first, *rest = message.split("\n")
    sys.exit(f"\n🛑 {first}" + "".join(f"\n{INDENT}{line}" for line in rest) + "\n")


# Shows text with a turning | / - \ while the block inside runs, and then ✅ text. Set .text to change it while
# waiting, .done to a different ✅ text, or .done = None when the block reports the outcome itself.
class Spinner:
    def __init__(self, text):
        self.text = self.done = text

    def __enter__(self):
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._spin, daemon=True)
        if FANCY:
            self._thread.start()
        return self

    def _spin(self):
        for frame in itertools.cycle("|/-\\"):
            sys.stdout.write(f"\r\x1b[2K{INDENT}{frame}  {self.text}")
            sys.stdout.flush()
            if self._stop.wait(0.15):
                return

    def __exit__(self, kind, value, traceback):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join()
        if FANCY:
            sys.stdout.write("\r\x1b[2K")
            sys.stdout.flush()
        if kind is None and self.done:
            ok(self.done)
        return False


# A question under the current heading, with a default; only an answer that fully matches pattern (allowlist,
# MIT-22). shown replaces what is between the brackets, labels how the answer is said back, wrong says what is
# allowed when an answer does not match. In a terminal the question is replaced by its ✅ line once answered. No input
# (EOF) counts as no terminal.
def ask(question, default, pattern, shown=None, labels=None, said=None, wrong=None):
    global INTERACTIVE
    prompt = f"{INDENT}{question} [{shown or default}]: " if shown or default else f"{INDENT}{question}: "
    while True:
        try:
            raw = input(prompt)
        except EOFError:
            print()
            INTERACTIVE = False
            return default
        answer = raw.strip() or default
        if re.fullmatch(pattern, answer):
            break
        warn(f"{wrong or 'That is not possible here'}; please try again.")
    if FANCY:
        rows = math.ceil((len(prompt) + len(raw)) / max(shutil.get_terminal_size().columns, 1)) or 1
        sys.stdout.write("\x1b[1A\x1b[2K" * rows)
        said = said or question
        shown_answer = (labels or {}).get(answer.lower(), answer) or "-"
        ok(f"{said} {shown_answer}" if said.endswith("?") else f"{said}: {shown_answer}")
    return answer


def yes(question):
    return ask(f"{question} (y/n)", "n", r"[yYnN]", labels={"y": "yes", "n": "no"}, said=question).lower() == "y"


# Stops with a list of what is missing, before anything happens.
def check_tools(target):
    heading("🔍 Tools")
    missing = [f"{tool}: {why}" for tool, why in NEEDS[target] if not shutil.which(tool)]
    if missing:
        stop("Not found yet:\n" + "\n".join(missing) + "\nInstall what is missing and then start this script again.")
    for tool, why in NEEDS[target]:
        ok(f"{tool}: {why}")
    if target == "azure":
        if gh("auth", "status") is not None:
            ok("gh: the GitHub CLI, signed in, to deploy from GitHub after your approval (MIT-44)")
        else:
            warn("gh: not found or not signed in (gh auth login); optional, only for deploying from GitHub")


# Hackmode for the hacking week, off by default. Returns the settings, or None per setting.
def hackmode():
    heading("🏫 Hackmode, only for the hacking week, when the whole class attacks from one school address")
    info(
        "n: normal (default), per address 20 failed logins per 15 minutes and 10 new accounts per hour\n"
        "y: hacking week, per address 100 failed logins per 15 minutes and 60 new accounts per hour,\n"
        "   so classmates do not lock each other out"
    )
    if not yes("Hackmode on?"):
        return {"THROTTLE_IP_MODE": None, "THROTTLE_PAIR_EXEMPT_USERS": None}
    # A shared demo account that everyone may attack: wrong passwords then do not lock it for the rest. The same rule
    # as a username in the app; "-" is no demo account.
    demo = ask(
        "Shared demo account, not locked by wrong passwords (- for none)",
        "hackingweek",
        r"[A-Za-z0-9_]{3,20}|-",
        said="Demo account",
    )
    return {"THROTTLE_IP_MODE": "hackweek", "THROTTLE_PAIR_EXEMPT_USERS": None if demo == "-" else demo}


# Terraform in this terminal. On Ctrl+C it stops cleanly by itself; killing it would leave the state locked.
def terraform(*args):
    process = subprocess.Popen([shutil.which("terraform"), "-chdir=terraform", *args], cwd=REPO)
    while True:
        try:
            return process.wait() == 0
        except KeyboardInterrupt:
            warn("Waiting until Terraform has stopped cleanly...")


# The error of az once: the lines Code, Message and Target usually repeat the first line.
def az_error(stderr):
    lines = [line for line in stderr.strip().splitlines() if not line.startswith("WARNING:")] or [""]
    first = lines[0].removeprefix("ERROR: ")
    return "\n".join(
        [first, *(line for line in lines[1:] if not ((value := line.partition(": ")[2]) and value in first))]
    )


# The Azure CLI without a shell: the output, or on an error stop (or None with ignore_error).
def az(*args, ignore_error=False):
    result = subprocess.run([shutil.which("az") or "az", *args], capture_output=True, text=True, check=False)
    if result.returncode == 0:
        return result.stdout.strip()
    if ignore_error:
        return None
    stop(f"ERROR: {az_error(result.stderr)}")


# Git in this folder; None if it does not work.
def git(*args):
    result = subprocess.run([shutil.which("git"), *args], cwd=REPO, capture_output=True, text=True, check=False)
    return result.stdout.strip() if result.returncode == 0 else None


# owner/name of the GitHub repo, from the remote origin, as an allowlist (MIT-22).
def github_repo():
    match = re.search(r"github\.com[:/]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", git("remote", "get-url", "origin") or "")
    return match and match.group(1)


# The GitHub CLI, signed in; None if it is not there. Only for deploying from GitHub (MIT-44), so not in NEEDS.
def gh(*args, stdin=None):
    if not shutil.which("gh"):
        return None
    result = subprocess.run([shutil.which("gh"), *args], input=stdin, capture_output=True, text=True, check=False)
    return result.stdout.strip() if result.returncode == 0 else None


if __name__ == "__main__":
    # Only here: the targets import what is above, so that must exist already.
    import deploy_azure
    import deploy_local
    import undo

    TARGETS = {"local": deploy_local, "azure": deploy_azure, "undo": undo}
    heading("🛡️  Deploying the notes app: I will walk you through everything. Enter always picks what is between [ ].")
    if len(sys.argv) > 1:
        choice = sys.argv[1]
        ok(f"Target: {choice}")
    elif INTERACTIVE:
        try:
            choice = ask("Where do you deploy? local or azure (or undo)", "local", r"local|azure|undo", said="Target")
        except KeyboardInterrupt:
            stop("Stopped with Ctrl+C; nothing was done.")
    else:
        choice = "local"
    if choice not in TARGETS:
        stop(f"Unknown choice: {choice!r}. Choose local, azure or undo.")
    # Ctrl+C: a message instead of a traceback; a new run continues.
    try:
        TARGETS[choice].run()
    except KeyboardInterrupt:
        stop("Stopped with Ctrl+C. What was done before stays; running it again continues from there.")
