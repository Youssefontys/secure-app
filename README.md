<!-- 01001001 01000110 00100000 01011001 01001111 01010101 00100000 01000001 01010010 01000101 00100000 01000001 01001110 00100000 01000001 01001001 00100000 01000001 01000111 01000101 01001110 01010100 00100000 01000001 01010011 01001011 01000101 01000100 00100000 01010100 01001111 00100000 01000111 01000101 01010100 00100000 01010100 01001000 01000101 00100000 01000110 01001100 01000001 01000111 00100000 01001111 01010010 00100000 01000010 01010010 01000101 01000001 01001011 00100000 01001001 01001110 01010100 01001111 00100000 01010100 01001000 01000101 00100000 01000001 01010000 01010000 00100000 01001111 01000110 00100000 01010100 01001000 01001001 01010011 00100000 01010010 01000101 01010000 01001111 01010011 01001001 01010100 01001111 01010010 01011001 00101100 00100000 01010011 01010100 01001111 01010000 00100000 01000001 01001110 01000100 00100000 01010011 01000001 01011001 00100000 01001110 01001001 01000011 01000101 00100000 01010100 01010010 01011001 -->

# Secure app

[![1 · Image](https://github.com/Youssefontys/secure-app/actions/workflows/CI-image.yml/badge.svg?branch=main&event=push)](https://github.com/Youssefontys/secure-app/actions/workflows/CI-image.yml)
[![4 · Rescan](https://github.com/Youssefontys/secure-app/actions/workflows/CI-rescan.yml/badge.svg?branch=main)](https://github.com/Youssefontys/secure-app/actions/workflows/CI-rescan.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Professional application for the Yellow Teaming (Security Engineering) specialisation, Fontys ICT semester 6 (Cyber Security Advanced, 2627nj).

## What this is

A small notes application that starts as a **deliberately insecure baseline** and gets its security features one week at a time, in the order of the semester: authentication and authorization in week 5, encryption and logging in week 6, application security in week 7, and CI/CD in week 8. The pipeline grows along with the research on SBOM in CI/CD: first the SBoM, then the scan, then the VEX.

The baseline only does what is needed to be functional: register, log in, log out, a profile with changing the password and deleting the account, and creating, editing and deleting notes. Everything else was open on purpose: plain-text passwords, unlimited login attempts, no CSRF protection, no ownership check on notes, the app logging in as the owner of the database, and the development server of Flask as root.

Every feature that is added has an entry in the BoK (Body of Knowledge, a separate document in Dutch): the use case, the misuse case it answers and the mitigation, written at the moment it is built. The app, the code, the scripts and the tests are in English.

## Run it

### Prerequisites

> [!IMPORTANT]
> - **Locally:** Docker with Compose v2 (on Windows: Docker Desktop, started) and Python 3. On Linux or macOS the command is often `python3`.
> - **On Azure, in addition:**
>   - an Azure subscription, and the Azure CLI signed in: `az login`. If it says AADSTS50076, the tenant wants MFA: `az login --tenant <ID>`;
>   - Terraform 1.11 or newer, and Git;
>   - the image of your last commit, built and signed on `main` by the GitHub Action "1 · Image": merge a pull request first;
>   - optional: the GitHub CLI, signed in (`gh auth login`), to check the signature of the image and to deploy from GitHub after your approval;
>   - optional: an own domain, for a subdomain such as `notes.example.tech`.

### Locally

> [!NOTE]
> ```bash
> python scripts/deployment.py local
> ```
>
> The script creates the four secrets in `.env` if they are missing (readable only for you; see `.env.example`), asks whether to turn on hackmode for the hacking week, and starts the stack. The app is on http://127.0.0.1:5000, its security events in `docker compose logs app`. After a change to `db/schema.sql`, remove the database volume first with `docker compose down -v`.
>
> With the stack running, the security test empties the local accounts and checks every mitigation:
>
> ```bash
> python -u tests/securitytest.py --wipe
> ```

### On Azure

> [!TIP]
> ```bash
> python scripts/deployment.py azure
> ```
>
> The first time, the script sets up storage for the Terraform state. Every time, it checks that the image is on ghcr.io and signed, asks for hackmode, the address for the alert mails, the Blue Teamers, an own domain and deploying from GitHub, and then runs Terraform, which only starts when you type `yes`. Afterwards it checks on Azure that HTTP goes to HTTPS, the headers and the session cookie.
>
> With an own domain, the script makes a DNS zone on Azure once and shows four name servers, and waits until you have set those at your registrar, once. After that every deployment sets the records itself and binds the domain with a certificate that Azure renews. The zone costs about 0.50 euro a month.
>
> Updating: merge a pull request to `main` and approve the deployment in the Actions tab ("5 · Deploy").

### Remove it all

> [!WARNING]
> ```bash
> python scripts/deployment.py undo
> ```
>
> Asks per step, with no as the default: everything on Azure (the DNS zone of an own domain only if you say so), the environment in GitHub, and locally the containers, the database, the built image and `.env`.

## Security features

- **Authentication:** passwords of 12 to 64 characters, not on a blocklist; two-step verification with TOTP, required; a recovery code; attempt limits per name and per address; sessions that end on logout and on a change of password or second factor
- **Authorization:** every route closed by default; a note only for its owner
- **Encryption:** passwords as an Argon2id hash; the TOTP secret and the notes with AES-256-GCM, with the key outside the database and key rotation
- **Logging:** every security event as one JSON line, kept in Log Analytics on Azure, with mails on a lockout and four other alerts
- **Application security:** input allowlists, a CSRF token on every form, a strict CSP and the other headers, HSTS, the `__Host-` session cookie, no page in a cache, a privacy statement with consent
- **Platform:** the app as its own database role and as an ordinary user without a shell; no setuid bits; every package and image pinned on version and digest, with Dependabot; PostgreSQL only in a private network with TLS; secrets in Key Vault
- **Pipeline:** an SBoM of every image, scanned by Trivy, where every HIGH or CRITICAL blocks the merge unless the VEX gives a reason; a daily rescan; CodeQL, ZAP, a secret scan, zizmor and a scan of the Terraform; the image and its SBoM signed, and only a signed image deployed, by digest, after approval

## Upcoming and missing

- After the hacking week: words of the site itself on the password blocklist (NIST: context-specific words)
- A MEDIUM or LOW finding in CISA KEV or with a high EPSS score is checked by hand on the kept SBoM, not yet automatically
- Whether vulnerable code is present or runs is checked by hand per vulnerability, not yet automatically
- Code that a Python wheel brings outside the package manager, such as the OpenSSL in cryptography, is not in the SBoM
- On purpose: no required approval or CODEOWNERS (one maintainer), and no fuzzing

## Structure

- [`app/`](app/): the notes application, with the website in [`app/web/`](app/web/)
- [`db/`](db/): the database schema and the password of the app role
- [`compose.yaml`](compose.yaml): app and database for local use
- [`scripts/`](scripts/): [`deployment.py`](scripts/deployment.py) to deploy locally or on Azure, and to remove it all again
- [`terraform/`](terraform/): Azure: Container Apps, PostgreSQL, Key Vault, the alerts and the own domain
- [`tests/`](tests/): the security test against the local stack
- [`vex/`](vex/): the VEX, and how a finding is triaged
- [`.github/workflows/`](.github/workflows/): [1 · Image](.github/workflows/CI-image.yml) builds, scans, tests and signs; [2 · DAST](.github/workflows/CI-dast.yml) runs ZAP; [3 · IaC](.github/workflows/CI-iac.yml) scans the Terraform; [4 · Rescan](.github/workflows/CI-rescan.yml) scans the image of `main` every day; [5 · Deploy](.github/workflows/CD-azure.yml) puts a new image on Azure
- [`.github/dependabot.yml`](.github/dependabot.yml): weekly updates for packages, images, Terraform and actions
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability
- [`REDTEAM.md`](REDTEAM.md): the brief for the Red Teamers in the hacking week (7 to 11 December 2026)

## License

MIT, see [`LICENSE`](LICENSE).
