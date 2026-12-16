# Deploys on Azure: the state storage once, the image GitHub built, Terraform, and optionally deploying from GitHub
# (MIT-44). Start through deployment.py.

import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import deployment
from deployment import (
    REPO,
    Spinner,
    ask,
    az,
    az_error,
    check_tools,
    gh,
    git,
    github_repo,
    hackmode,
    heading,
    info,
    ok,
    stop,
    terraform,
    warn,
    yes,
)

# If a tenant requires MFA, az login skips it (AADSTS50076) and there is no subscription; --tenant does ask for it.
AZ_LOGIN_HELP = """First sign in to Azure: you are not signed in yet, or no subscription was found.
   az login
Does az login say "Authentication failed against tenant <ID>" with AADSTS50076? Then that tenant wants a
second step (MFA). Sign in to that tenant, and approve it in your authenticator app:
   az login --tenant <ID>
Then again: python scripts/deployment.py azure"""
# An email address, as an allowlist (MIT-22); the same rule as the validation of alert_email in terraform/variables.tf.
EMAIL = r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}"
EMAILS = rf"-|{EMAIL}(,{EMAIL})*"  # none (-), or addresses separated by commas
# How long the mails a deploy causes itself are held back (alerts.tf, the rule "deploy"): the same 30 minutes as the
# pause after every alert. 15 left only 49 seconds to spare (measured), and Azure allows nothing in between.
MUTE_MINUTES = 30
# The schema job and the app (app.tf): the names follow from local.name in main.tf, which never changes.
SCHEMA_JOB = ["--resource-group", "rg-notes", "--name", "caj-notes-schema"]
APP = ["--resource-group", "rg-notes", "--name", "ca-notes"]
ENVIRONMENT = "cae-notes"
# The DNS zone of an own domain: apart from rg-notes, because undo keeps it (domain.tf).
ZONE_RG = "rg-notes-dns"
# An own domain, as an allowlist (MIT-22): only a subdomain, because only that can point to the app with a CNAME.
DOMAIN = r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){2,}[A-Za-z]{2,63}"


# The digest (sha256:...) of a public image on ghcr.io, or None: Container Apps does not sign in to ghcr.io.
def image_digest(repo, tag):
    accept = (
        "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, "
        "application/vnd.docker.distribution.manifest.v2+json"
    )
    try:
        with urllib.request.urlopen(f"https://ghcr.io/token?scope=repository:{repo}:pull", timeout=15) as response:
            token = json.load(response)["token"]
        request = urllib.request.Request(
            f"https://ghcr.io/v2/{repo}/manifests/{tag}",
            method="HEAD",
            headers={"Authorization": f"Bearer {token}", "Accept": accept},
        )
        with urllib.request.urlopen(request, timeout=15) as response:
            digest = response.headers.get("Docker-Content-Digest", "")
            return digest if response.status == 200 and re.fullmatch(r"sha256:[0-9a-f]{64}", digest) else None
    except (urllib.error.URLError, KeyError, ValueError):
        return None


# All outputs of Terraform at once ({} without a state): each call takes about half a minute.
def outputs():
    result = subprocess.run(
        [shutil.which("terraform"), "-chdir=terraform", "output", "-json"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return {}
    return {
        name: out["value"] for name, out in json.loads(result.stdout or "{}").items() if out.get("value") is not None
    }


# The region of the state storage, so the app goes there too; "" if backend.conf or the group is gone.
def state_region():
    conf = (REPO / "backend.conf").read_text(encoding="utf-8")
    match = re.search(r'resource_group_name\s*=\s*"([^"]+)"', conf)
    if not match:
        return ""
    return az("group", "show", "--name", match.group(1), "--query", "location", "-o", "tsv", ignore_error=True) or ""


# Opens the window that holds back the mails a deploy causes itself, for MUTE_MINUTES. A failure only costs such a
# mail, so it warns instead of stopping.
def mute_own_alerts(rule_id, announce=True):
    if not rule_id:
        return
    url = f"https://management.azure.com{rule_id}?api-version=2021-08-08"
    got = az("rest", "--method", "get", "--url", url, ignore_error=True)
    if got is not None:
        rule = json.loads(got)
        start = datetime.now(UTC)
        until = start + timedelta(minutes=MUTE_MINUTES)
        rule["properties"]["schedule"] = {
            "effectiveFrom": f"{start:%Y-%m-%dT%H:%M:%S}",
            "effectiveUntil": f"{until:%Y-%m-%dT%H:%M:%S}",
            "timeZone": "UTC",
        }
        # As a file: az is a .cmd on Windows, and cmd.exe mangles the quotes of JSON on the command line.
        with tempfile.TemporaryDirectory() as folder:
            body = Path(folder) / "rule.json"
            body.write_text(
                json.dumps({key: rule[key] for key in ("location", "tags", "properties") if key in rule}),
                encoding="utf-8",
            )
            put = az("rest", "--method", "put", "--url", url, "--body", f"@{body}", ignore_error=True)
        if put is not None:
            if announce:
                ok(
                    f"Mails about this deploy itself (Key Vault reads, a new revision, roles) held back until "
                    f"{until.astimezone():%H:%M}"
                )
            return
    warn("Could not hold back the mails about this deploy itself; a mail from the Key Vault alert may follow.")


# az containerapp job ... for the schema job, as text; "" if az cannot tell.
def schema_job(*args):
    return az("containerapp", "job", *args, *SCHEMA_JOB, "-o", "tsv", ignore_error=True) or ""


# Waits until one run of the schema job is no longer running, and returns how it ended.
def schema_run_status(run):
    status, until = "", time.monotonic() + 420  # the job's own deadline is 300 s (app.tf), plus starting up
    while run and time.monotonic() < until:
        status = schema_job("execution", "show", "--job-execution-name", run, "--query", "properties.status")
        if status not in ("Running", "Processing"):
            break
        time.sleep(10)
    return status


# Waits for the schema job, which Terraform starts but does not wait for; without it every login is a 500. If its last
# run failed, it starts it once more (once seen on 20-11-2026).
def check_schema_job():
    heading("🗄️  The database: the schema job, which sets the password the app logs in with")
    with Spinner("Waiting for its run") as spinner:
        run = schema_job("execution", "list", "--query", "sort_by([], &properties.startTime)[-1].name")
        status = schema_run_status(run)
        spinner.done = None
    if run and status != "Succeeded":
        warn(f"Its last run ended as {status or 'unknown'}; starting it once more")
        with Spinner("Waiting for the new run") as spinner:
            run = schema_job("start", "--query", "name")
            status = schema_run_status(run)
            spinner.done = None
    if status == "Succeeded":
        ok("Ready")
    else:
        warn(
            "Not seen to finish. If logging in or registering gives an error, start it by hand; if that fails too,\n"
            "look at the job caj-notes-schema in the portal (Execution history):\n"
            f"   az containerapp job start {' '.join(SCHEMA_JOB)}"
        )


# The own domains on the app, with how each is bound: {name: "SniEnabled" or "Disabled"}; {} without an app.
def app_domains():
    rows = az(
        "containerapp", "hostname", "list", *APP, "--query", "[].[name, bindingType]", "-o", "tsv", ignore_error=True
    )
    return dict(line.split("\t")[:2] for line in (rows or "").splitlines() if "\t" in line)


# az for a step that may fail while DNS is not there yet: None if it worked, otherwise the error of az.
def az_attempt(*args):
    result = subprocess.run([shutil.which("az") or "az", *args], capture_output=True, text=True, check=False)
    return None if result.returncode == 0 else az_error(result.stderr)


# The DNS zone of the own domain, made once in its own resource group and kept by undo, so the name servers at the
# registrar are set once (about 0.50 euro a month). Returns its name servers.
def dns_zone(zone, region):
    heading(f"🌐 The DNS zone of {zone}, in {ZONE_RG}")
    servers = az(
        "network",
        "dns",
        "zone",
        "show",
        "--resource-group",
        ZONE_RG,
        "--name",
        zone,
        "--query",
        "nameServers",
        "-o",
        "tsv",
        ignore_error=True,
    )
    new = not servers
    if new:
        with Spinner("Made"):
            az("group", "create", "--name", ZONE_RG, "--location", region, "--tags", "app=secure-app", "-o", "none")
            servers = az(
                "network",
                "dns",
                "zone",
                "create",
                "--resource-group",
                ZONE_RG,
                "--name",
                zone,
                "--tags",
                "app=secure-app",
                "--query",
                "nameServers",
                "-o",
                "tsv",
            )
        warn(
            "Now, once, at your registrar (for get.tech: the name servers of the domain), replace the name servers\n"
            "with these four, and leave out the trailing dot if it does not take it:"
        )
    else:
        ok("Already there; at your registrar the name servers must be these four:")
    info("\n".join(servers.split()))
    # A new zone has new name servers: wait until they are at the registrar, so they are not missed in the output above.
    # The registrar passes them on in minutes; the binding after Terraform waits for that.
    if new and deployment.INTERACTIVE:
        ask(
            "Type y once these four are saved at your registrar",
            "",
            r"[yY]",
            said="Saved at the registrar",
            labels={"y": "yes"},
        )
    return servers.split()


# Binds the own domain to the app with a free certificate that Azure renews. After the apply, not in Terraform: Azure
# needs the records of domain.tf to be visible first. Returns its https address, or None.
def own_domain(domain):
    heading(f"🌐 Your own domain: {domain}")
    domains = app_domains()
    if domains.get(domain) == "SniEnabled":
        ok("On the app, with a certificate that Azure renews itself")
        return f"https://{domain}"
    # Right after the apply, or right after you set the name servers, the records may not be visible everywhere yet.
    bound, error = False, None
    with Spinner("Adding the domain to the app") as spinner:
        spinner.done = None
        for attempt in range(1, 31):
            if domain not in domains:
                spinner.text = "Adding the domain to the app"
                error = az_attempt("containerapp", "hostname", "add", "--hostname", domain, *APP)
            else:
                spinner.text = "Azure makes the certificate and binds it; this can take up to 20 minutes"
                error = az_attempt(
                    "containerapp",
                    "hostname",
                    "bind",
                    "--hostname",
                    domain,
                    *APP,
                    "--environment",
                    ENVIRONMENT,
                    "--validation-method",
                    "CNAME",
                )
            if error is None and domain not in domains:
                domains[domain] = "Disabled"
                continue
            if error is None and app_domains().get(domain) == "SniEnabled":
                bound = True
                break
            spinner.text = (
                f"Azure does not see the records yet; trying again every minute ({attempt} of 30, Ctrl+C stops)"
            )
            time.sleep(60)
    if bound:
        ok("On the app, with a certificate that Azure renews itself")
        return f"https://{domain}"
    warn(
        f"Not on the app yet: {error or 'not bound yet'}\n"
        "Are the name servers at your registrar those of the zone above? A change there can take up to an hour.\n"
        "Check them, then run this script again; it continues here."
    )
    return None


# What is wrong in the answers of the app on Azure; empty is fine. The same checks as CD-azure.yml: change both.
def site_problems(headers, plain):
    want = {
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    problems = [
        f"no {name}: {value}" for name, value in want.items() if value.lower() not in (headers.get(name) or "").lower()
    ]
    cookie = next((c for c in headers.get_all("Set-Cookie") or [] if c.startswith("__Host-session=")), None)
    flags = [part.strip().lower() for part in (cookie or "").split(";")[1:]]
    if cookie is None:
        problems.append("no session cookie __Host-session")
    else:
        problems += [
            f"the cookie __Host-session without {flag}"
            for flag in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/")
            if flag.lower() not in flags
        ]
    if any(flag.startswith("domain=") for flag in flags):
        problems.append("the cookie __Host-session has a Domain")
    if plain is None or plain.status != 301 or not (plain.headers.get("Location") or "").startswith("https://"):
        problems.append(f"HTTP does not go to HTTPS with a 301 (got {plain.status if plain else 'no answer'})")
    return problems


# The app on Azure, asked as a browser would, without following redirects. A new revision can take a minute to answer.
def live_problems(url):
    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    def fetch(address):
        try:
            return urllib.request.build_opener(Stay).open(address, timeout=30)
        except urllib.error.HTTPError as error:
            return error
        except OSError:
            return None

    for _ in range(10):
        page = fetch(f"{url}/login")
        if page is not None and page.status == 200:
            return site_problems(page.headers, fetch(f"http://{urllib.parse.urlsplit(url).netloc}/login"))
        time.sleep(10)
    return [f"{url}/login did not answer with 200 within 100 seconds"]


# The environment azure in GitHub (MIT-44): only main, only after your approval. The IDs as secrets, so the public log
# does not show them.
def setup_github(github, client_id):
    heading("🚀 GitHub: the environment azure, only for main, with you as the reviewer")
    with Spinner("Setting it up") as spinner:
        spinner.done = None
        me = gh("api", "user", "--jq", ".id")
        settings = {
            "reviewers": [{"type": "User", "id": int(me or 0)}],
            "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
        }
        done = (
            me is not None
            and gh("api", "-X", "PUT", f"repos/{github}/environments/azure", "--input", "-", stdin=json.dumps(settings))
            is not None
        )
        branches = gh(
            "api", f"repos/{github}/environments/azure/deployment-branch-policies", "--jq", ".branch_policies[].name"
        )
        if done and "main" not in (branches or "").split():
            done = (
                gh(
                    "api",
                    "-X",
                    "POST",
                    f"repos/{github}/environments/azure/deployment-branch-policies",
                    "-f",
                    "name=main",
                    "-f",
                    "type=branch",
                )
                is not None
            )
        account = (az("account", "show", "--query", "[tenantId, id]", "-o", "tsv", ignore_error=True) or "").split()
        ids = dict(zip(("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"), [client_id, *account]))
        for name, value in ids.items():
            done = (
                done
                and bool(value)
                and gh("secret", "set", name, "--env", "azure", "--repo", github, stdin=value) is not None
            )
        # Only with this variable does "5 · Deploy" run at all (CD-azure.yml); undo removes it.
        done = done and gh("variable", "set", "AZURE_DEPLOY", "--body", "on", "--repo", github) is not None
    if done:
        ok('Set: the next merge to main waits for your approval in the Actions tab ("5 · Deploy"), then goes to Azure')
    else:
        warn(
            "Not everything worked; the app on Azure is fine. Set it by hand in Settings, Environments, azure:\n"
            "only the branch main, yourself as required reviewer, and the secrets AZURE_CLIENT_ID\n"
            "(terraform -chdir=terraform output -raw deploy_client_id), AZURE_TENANT_ID and AZURE_SUBSCRIPTION_ID;\n"
            "and in Settings, Variables, the repository variable AZURE_DEPLOY with the value on."
        )


# Everything for Azure at once: the state storage if it is not there yet, the image GitHub built, and Terraform.
def run():
    check_tools("azure")
    heading("☁️  Azure")
    # Without a sign-in nothing is possible; then first explain how, also for a tenant that requires MFA.
    account = az("account", "show", "--query", "[name, user.name]", "-o", "tsv", ignore_error=True)
    if account is None:
        stop(AZ_LOGIN_HELP)
    subscription, login = (account.splitlines() + ["", ""])[:2]
    ok(f"Signed in, subscription: {subscription}")

    # Stop if this folder is behind main: a fix already on main would quietly stay off Azure (it happened once).
    with Spinner("This folder has every commit of main"):
        behind = (
            git("fetch", "origin", "main") is not None
            and git("merge-base", "--is-ancestor", "origin/main", "HEAD") is None
        )
        if behind:
            stop(
                "This folder is missing commits that are already on main on GitHub; a merge there does not come here by\n"
                "itself. Get them first:\n"
                "   git switch main\n"
                "   git pull\n"
                "Then again: python scripts/deployment.py azure"
            )

    # Chicken and egg: Terraform needs a place for its state before it makes anything; a script sets that up once.
    if (REPO / "backend.conf").exists():
        ok("Storage for the Terraform state: already there (backend.conf)")
    else:
        warn("No storage for the Terraform state yet; setup_azure.py sets it up once now.")
        if (
            subprocess.run([sys.executable, str(REPO / "scripts" / "setup_azure.py")], cwd=REPO, check=False).returncode
            != 0
        ):
            sys.exit(1)

    # The tag is the content of app/ in your last commit (see CI-image.yml): a commit without an app change reuses it.
    github, tree = github_repo(), git("rev-parse", "HEAD:app")
    if not (github and tree):
        stop("No GitHub repo found (git remote get-url origin); the image comes from GitHub Actions.")
    # ghcr.io wants lower case; the OIDC token of GitHub names the repo exactly as GitHub does (deploy.tf).
    repo, github = (
        github.lower(),
        gh("repo", "view", github, "--json", "nameWithOwner", "--jq", ".nameWithOwner") or github,
    )
    tag = f"app-{tree}"
    heading(f"📦 The image of app/ as in your last commit: ghcr.io/{repo}:{tag}")
    with Spinner("Looking it up on ghcr.io") as spinner:
        digest = image_digest(repo, tag)
        spinner.done = None
    # By digest, like CD-azure.yml: the container app runs exactly this image, also after a cold start.
    image = f"ghcr.io/{repo}@{digest}"
    if not digest:
        stop(
            "That image is not on ghcr.io yet, or it is not public.\n"
            'Put your last commit on main with a pull request and wait until the GitHub Action "1 · Image" is green\n'
            "after that, a few minutes:\n"
            f"   https://github.com/{repo}/actions\n"
            "Then again: python scripts/deployment.py azure"
        )
    ok(f"Ready, and Container Apps may pull it: {digest}")
    # And signed by CI-image.yml on main, the image and its SBoM; without gh only a warning.
    if gh("auth", "status") is None:
        warn("Not checked whether GitHub signed this image: gh is missing or not signed in (gh auth login).")
    else:
        with Spinner("Signed by CI-image.yml on main: the image and its SBoM"):
            for kind in ("https://slsa.dev/provenance/v1", "https://cyclonedx.org/bom"):
                if (
                    gh(
                        "attestation",
                        "verify",
                        f"oci://{image}",
                        "--repo",
                        github,
                        "--predicate-type",
                        kind,
                        "--source-ref",
                        "refs/heads/main",
                        "--signer-workflow",
                        f"{github}/.github/workflows/CI-image.yml",
                    )
                    is None
                ):
                    stop(
                        f"This image has no valid signature ({kind}) from CI-image.yml on main.\n"
                        'An image only gets one when the GitHub Action "1 · Image" runs on main, which it does on every\n'
                        f"push there; or start it by hand: https://github.com/{repo}/actions/workflows/CI-image.yml\n"
                        "Then again: python scripts/deployment.py azure"
                    )

    heading("🔧 Terraform: connecting to the state storage")
    print()
    # -reconfigure: after a new bootstrap .terraform still knows the old storage.
    if not terraform("init", "-input=false", "-reconfigure", "-backend-config=../backend.conf"):
        stop("terraform init did not work; the message is above.")
    # What the previous deployment left in the state, read once: the Blue Teamers, deploying from GitHub, the mail rule.
    with Spinner("Connected; reading what the previous deployment left"):
        before = outputs()

    hack = hackmode() if deployment.INTERACTIVE else {"THROTTLE_IP_MODE": None, "THROTTLE_PAIR_EXEMPT_USERS": None}
    # The alert mails go by default to the address of az login; not in the public repo.
    email = login if re.fullmatch(EMAIL, login) else ""
    # The Blue Teamers get the same mail. A new run offers the same ones again, so they are not dropped.
    blue = before.get("blue_team_emails") or "-"
    if deployment.INTERACTIVE:
        heading("📧 Mails: on a lockout and the other alerts Azure sends a mail within a few minutes")
        email = ask(
            "To which address?", email or "-", EMAIL, said="Address", wrong="One address, such as name@example.com"
        )
        blue = ask(
            "Extra addresses for the Blue Teamers, separated by commas (- for none)",
            blue,
            EMAILS,
            said="Blue Teamers",
            wrong="Addresses separated by commas, without spaces, or - for none",
        )
    # An own domain: the one already on the app is offered again. Without a terminal only that one is checked.
    domain = next(iter(app_domains()), "-")
    if deployment.INTERACTIVE:
        heading("🌐 An own domain next to the address of Azure, with a free certificate of Azure")
        info(
            "Only a subdomain, such as notes.example.tech. Once, you set the name servers of the domain at your\n"
            "registrar to those of Azure; after that every deployment sets the records itself, and undo removes them."
        )
        domain = ask(
            "Which domain (- for none)?",
            domain,
            rf"-|{DOMAIN}",
            said="Domain",
            wrong="Only a subdomain, such as notes.example.tech, not example.tech itself; or - for none",
        ).lower()
    if not re.fullmatch(EMAIL, email):
        stop("No email address for the alert; run this script in a terminal and fill one in.")
    blue = [] if blue == "-" else blue.split(",")
    # Deploying from GitHub (MIT-44): once on, it stays on, also without gh; undo removes it. Otherwise only with gh.
    signed_in = gh("auth", "status") is not None
    from_github = bool(before.get("deploy_client_id"))
    if from_github or (deployment.INTERACTIVE and signed_in):
        heading("🚀 Deploying from GitHub after a merge, only once you approve it in the Actions tab (MIT-44)")
    if from_github:
        ok("On, and it stays on")
    elif deployment.INTERACTIVE and signed_in:
        from_github = yes("Turn it on?")
    # Exactly as the token of a job names the repo; with immutable subjects that includes the IDs of owner and repo.
    oidc = (
        gh("api", f"repos/{github}/actions/oidc/customization/sub", "--jq", ".sub_claim_prefix // empty")
        or f"repo:{github}"
    )
    variables = [
        f"app_image={image}",
        f"alert_email={email}",
        f"github_oidc_prefix={oidc}",
        f"deploy_from_github={'true' if from_github else 'false'}",
        f"blue_team_emails={json.dumps(blue)}",
    ]
    if region := state_region():
        variables.append(f"location={region}")
    if domain != "-":
        # notes.example.tech: the zone example.tech, the name notes. Before Terraform, so a new zone's name servers
        # can be set at the registrar while the apply runs.
        name, zone = domain.rsplit(".", 2)[0], ".".join(domain.rsplit(".", 2)[1:])
        dns_zone(zone, region or "northeurope")
        variables += [f"dns_zone={zone}", f"dns_name={name}"]
    if hack["THROTTLE_IP_MODE"]:
        variables += ["throttle_ip_mode=hackweek", "min_replicas=1"]
    if hack["THROTTLE_PAIR_EXEMPT_USERS"]:
        variables.append(f"throttle_pair_exempt_users={hack['THROTTLE_PAIR_EXEMPT_USERS']}")

    # Before Terraform (its plan already reads Key Vault) and again after it.
    mute_own_alerts(before.get("deploy_mute_rule_id"), announce=False)
    heading("🏗️  Terraform: it first shows what it is going to do, and only starts when you type yes")
    print()
    # The question for yes stays: this turns on resources that cost money.
    if not terraform("apply", *(f"-var={v}" for v in variables)):
        stop("terraform apply did not work, or you did not type yes; the message is above.")
    # And what this deployment left in the state, read once: the address, the mail rule, the identity for GitHub.
    heading("🔕 Alerts")
    with Spinner("Reading what Terraform made") as spinner:
        after = outputs()
        spinner.done = None
    mute_own_alerts(after.get("deploy_mute_rule_id"))
    check_schema_job()
    url = after.get("app_url", "")
    if from_github and signed_in:
        setup_github(github, after.get("deploy_client_id", ""))
    own = own_domain(domain) if url and domain != "-" else None
    heading("🔎 On Azure: HTTPS, the headers and the session cookie")
    if not url:
        warn("No address in the Terraform output, so not checked.")
    else:
        with Spinner("Asking the app as a browser would") as spinner:
            # On the own domain too: it has its own certificate, and the cookie must work there just the same.
            problems = [f"{address}: {p}" for address in filter(None, (url, own)) for p in live_problems(address)]
            spinner.done = None
        if problems:
            stop(
                f"The app is on {own or url}, but on Azure:\n"
                + "\n".join(f"   {p}" for p in problems)
                + "\nWhat decides this: HTTPS_ONLY and the ingress in terraform/app.tf, the headers in app/app.py."
            )
        ok(
            "HTTP goes to HTTPS (301), HSTS, CSP, nosniff, no-store, and __Host-session with Secure, HttpOnly,\n"
            f"SameSite=Lax, Path=/ and no Domain{', on both addresses' if own else ''}"
        )
    heading(f"🎉 Done! The app is on {own or url}" + (f" (and on {url})" if own else ""))
    info(
        'Updating: merge a pull request to main, and approve the deployment in the Actions tab ("5 · Deploy");\n'
        'without GitHub set up, wait until the Action "1 · Image" is green and run this script again.\n'
        "Everything gone again, so it costs nothing: python scripts/deployment.py undo"
    )
    print()
