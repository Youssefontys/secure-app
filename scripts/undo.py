# Everything gone again, on Azure and locally. Start through deployment.py undo.
# Every step asks first, no by default; so without a terminal nothing happens.

import os
import re
import shutil
import subprocess

from deployment import (
    ENV,
    REPO,
    SECRETS,
    Spinner,
    az,
    az_error,
    check_tools,
    gh,
    github_repo,
    heading,
    info,
    ok,
    stop,
    terraform,
    warn,
    yes,
)


# Removes a resource group and waits for it; the error of az, or None.
def delete_group(name):
    result = subprocess.run(
        [shutil.which("az"), "group", "delete", "--name", name, "--yes"], capture_output=True, text=True, check=False
    )
    return None if result.returncode == 0 else az_error(result.stderr)


def run():
    conf = REPO / "backend.conf"
    # Azure first, and the state storage last: without state Terraform no longer knows what must go.
    heading("☁️  Azure")
    if not conf.exists():
        ok("No backend.conf, so no deployment on Azure that Terraform knows")
    elif yes("Remove everything on Azure: the app, the database with all notes, and the storage of the state?"):
        check_tools("azure")
        heading("🏗️  Terraform: removing everything; type yes when it asks")
        print()
        # The values do not matter for removing, but Terraform wants them.
        if not (
            terraform("init", "-input=false", "-reconfigure", "-backend-config=../backend.conf")
            and terraform(
                "destroy",
                "-var=app_image=gone",
                "-var=alert_email=nobody@example.com",
                "-var=github_oidc_prefix=repo:nobody/gone",
            )
        ):
            stop(
                "terraform destroy did not work, or you did not type yes; the state storage and backend.conf stay.\n"
                "Is the state storage itself already gone? Then only remove backend.conf."
            )
        rg = re.search(
            r'^resource_group_name\s*=\s*"([A-Za-z0-9_.-]+)"', conf.read_text(encoding="utf-8"), re.MULTILINE
        )
        if not rg:
            stop("No resource group in backend.conf; remove the state storage yourself in the portal.")
        heading(f"🗄️  The state storage: {rg.group(1)}")
        with Spinner("Removing it; this takes a few minutes") as spinner:
            error = delete_group(rg.group(1))
            spinner.done = None
        if error:
            stop(f"az group delete did not work; backend.conf stays, so you can try again.\n{error}")
        conf.unlink()
        # Only a cache: the providers and where the state was; init fetches it again.
        shutil.rmtree(REPO / "terraform" / ".terraform", ignore_errors=True)
        ok("Gone, with backend.conf and terraform/.terraform")
        info(
            "Through purge protection the Key Vaults stay deleted for 90 days; that costs nothing, and a new\n"
            "deployment picks new names. NetworkWatcherRG, which Azure makes itself, costs nothing and stays."
        )
        heading("🚀 GitHub")
        github = github_repo()
        # Without this variable "5 · Deploy" no longer runs, so GitHub does not recreate the environment.
        if github and gh("variable", "delete", "AZURE_DEPLOY", "--repo", github) is not None:
            ok("Deploying from GitHub is off: the variable AZURE_DEPLOY is gone")
        # Without Azure the environment only makes every push to main wait for nothing.
        if (
            github
            and gh("api", f"repos/{github}/environments/azure") is not None
            and yes("Also remove the environment azure, with its three IDs?")
        ):
            if gh("api", "-X", "DELETE", f"repos/{github}/environments/azure") is None:
                warn("That did not work; remove it yourself in Settings, Environments.")
            else:
                ok("The environment azure is gone")
    # The DNS zone of an own domain stays on purpose, so the name servers are set once; its records went with destroy.
    zones = (
        shutil.which("az")
        and az(
            "network",
            "dns",
            "zone",
            "list",
            "--resource-group",
            "rg-notes-dns",
            "--query",
            "[].name",
            "-o",
            "tsv",
            ignore_error=True,
        )
        or ""
    ).split()
    if zones:
        heading(f"🌐 The DNS zone of {', '.join(zones)}")
        if yes("Also remove it?"):
            with Spinner("Removing it") as spinner:
                error = delete_group("rg-notes-dns")
                spinner.done = None
            if error:
                warn(f"That did not work; remove the resource group rg-notes-dns yourself in the portal.\n{error}")
            else:
                ok("Gone")
                # Otherwise a dangling delegation: whoever makes the same zone on Azure could answer for the domain.
                warn(
                    "Now set the name servers of the domain at your registrar back to their own, so they no longer\n"
                    "point to a zone that is gone."
                )
    heading("🐳 Locally")
    if yes("Remove the containers, the database with all notes, the built image and .env?"):
        check_tools("local")
        # The database before .env, or the app no longer starts. compose.yaml wants secrets on down too: placeholders.
        env = {**os.environ, **dict.fromkeys(SECRETS, "undo")}
        with Spinner("Removing the containers, the database and the image") as spinner:
            result = subprocess.run(
                [shutil.which("docker"), "compose", "down", "--volumes", "--rmi", "local"],
                cwd=REPO,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            spinner.done = None
        if result.returncode != 0:
            stop(
                "docker compose down did not work; .env stays, otherwise it no longer matches the database.\n"
                f"{result.stderr.strip()}\nIs Docker running (on Windows: Docker Desktop)? Start it and try again."
            )
        ENV.unlink(missing_ok=True)
        ok("Gone. Start again: python scripts/deployment.py local")
    heading("🎉 Done.")
    print()
