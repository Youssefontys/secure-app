# Sets up the storage for the Terraform state on Azure once; after that Terraform does the rest (deployment.py azure).
# - The storage is encrypted with its own key (RSA 4096) in Key Vault, with purge protection.
# - Separated roles: whoever runs this manages the key; the identity of the storage may only use it.
# - No shell, and an allowlist on all input (letters, digits, - _ .): on Windows cmd.exe still reads the arguments.
# Adapted from BOK-SECENGINEER. Works on Windows and Linux.

import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

# Questions, stopping, az and the UTF-8 output: the same as deployment.py, which started this script.
import deployment
from deployment import Spinner, ask, az, az_error, heading, info, ok, stop, yes

# backend.conf goes into the root folder of the repo, where deployment.py and terraform init look for it.
BACKEND_CONF = Path(__file__).resolve().parent.parent / "backend.conf"
# The same region as terraform/variables.tf.
DEFAULT_LOCATION = "northeurope"
# Struck through in the question; whoever already has resources there may still type one of these in.
# They refused PostgreSQL B1ms, new tenants or a log alert for this subscription.
CLOSED_LOCATIONS = ("francecentral", "westeurope", "germanywestcentral", "belgiumcentral")
DEFAULT_RG_NAME = "rg-tfstate-mgmt"
PROPAGATION_WAIT = 120
# Allowlist for a subscription ID: a GUID, nothing else.
GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
# Errors that belong to propagation in Azure and pass by themselves, and errors that mean it is already there.
RETRYABLE = ("ResourceNotFound", "ConnectionAbortedError", "PrincipalNotFound", "AuthorizationFailed")
IGNORABLE = ("RoleAssignmentExists", "already exists")


# Ctrl+C: a message instead of a traceback. What az already made stays; deploy_azure.py then starts this again.
sys.excepthook = lambda kind, value, tb: (
    print("\n🛑 Stopped with Ctrl+C.\n") if kind is KeyboardInterrupt else sys.__excepthook__(kind, value, tb)
)


# Like az, but tries again while Azure is still busy; "already exists" counts as success. The spinner says so.
def az_retry(*args, tries=10, delay=10, spinner=None):
    base = spinner.text if spinner else ""
    for attempt in range(1, tries + 1):
        result = subprocess.run([shutil.which("az") or "az", *args], capture_output=True, text=True, check=False)
        err = result.stderr.strip()
        if result.returncode == 0 or any(x in err for x in IGNORABLE):
            if spinner:
                spinner.text = base
            return result.stdout.strip()
        if attempt == tries or not any(x in err for x in RETRYABLE):
            stop(f"ERROR: {az_error(err)}")
        if spinner:
            spinner.text = f"{base} (Azure is still busy; attempt {attempt + 1} of {tries})"
        time.sleep(delay)
        delay += 5


def assign(role, assignee, scope):
    with Spinner(f"Role: {role}") as spinner:
        az_retry(
            "role",
            "assignment",
            "create",
            "--role",
            role,
            "--assignee",
            assignee,
            "--scope",
            scope,
            "-o",
            "none",
            spinner=spinner,
        )


# The deployment itself.
heading("🛡️  Azure Terraform Bootstrap: once, the storage in which Terraform remembers what is on Azure")
info("After that Terraform does the rest. Enter always picks what is between [ ].")
# Without a terminal every question would get its default, "Start?" included: then nothing is made, and no traceback.
if not deployment.INTERACTIVE:
    stop("Setting up the state storage asks a few questions; run python scripts/deployment.py azure in a terminal.")

# 1. Signed in, and the subscription. Not az login here: az() captures its output, so its question would be invisible.
heading("☁️  Azure")
name = az("account", "show", "--query", "name", "-o", "tsv", ignore_error=True)
if not name:
    stop(
        "First sign in to Azure: az login\n"
        'Does it say "Authentication failed against tenant <ID>" with AADSTS50076? Then that tenant wants MFA:\n'
        "   az login --tenant <ID>\n"
        "Then run this script again."
    )
ok(f"Signed in, subscription: {name}")
if yes("Another subscription?"):
    az("account", "set", "--subscription", ask("Subscription ID", "", GUID))
sub_id = az("account", "show", "--query", "id", "-o", "tsv")
tenant_id = az("account", "show", "--query", "tenantId", "-o", "tsv")
me = az("ad", "signed-in-user", "show", "--query", "id", "-o", "tsv")

# 2. Providers
heading("🧩 Providers, once per subscription")
for namespace in ("Microsoft.Storage", "Microsoft.KeyVault", "Microsoft.ManagedIdentity"):
    with Spinner(namespace) as spinner:
        az_retry("provider", "register", "--namespace", namespace, "--wait", "-o", "none", tries=2, spinner=spinner)

# 3. Input; with four digits after it the name of the storage stays within the 3 to 24 characters of Azure.
heading("📝 A few choices; the default is fine")
rg = ask("Resource Group name", DEFAULT_RG_NAME, r"[A-Za-z0-9_.-]{0,89}[A-Za-z0-9_-]")
# Strike through with a combining stroke per letter: works in every terminal that shows UTF-8, without colour codes.
closed = " | ".join("".join(char + "̶" for char in loc) for loc in CLOSED_LOCATIONS)
location = ask("Region", DEFAULT_LOCATION, r"[a-z0-9]+", shown=f"{DEFAULT_LOCATION} | {closed}")
container = ask("Blob container name", "tfstate", r"[a-z0-9](?!.*--)[a-z0-9-]{1,61}[a-z0-9]")
prefix = ask("Storage prefix (3-10 chars)", "tfstate", r"[a-z0-9]{3,10}", said="Storage prefix")
sa_name = f"{prefix}{random.randint(1000, 9999)}"
suffix = random.randint(1000, 9999)
mi_name, kv_name, key_name = f"mi-{prefix}-{suffix}", f"kv-{prefix}-{suffix}", "tfstate-cmk-key"
if ask("Start? (y/n)", "y", r"[yYnN]", labels={"y": "yes", "n": "no"}, said="Start?").lower() != "y":
    heading("👋 Nothing created. See you later!")
    print()
    sys.exit(0)

heading(f"🚀 Setting up, in {location}; this takes a few minutes")
with Spinner(f"Resource group: {rg}"):
    az("group", "create", "--name", rg, "--location", location, "-o", "none")

# A. The identity of the storage, and wait until Azure knows it.
with Spinner(f"Identity for the storage: {mi_name}") as spinner:
    az_retry(
        "identity",
        "create",
        "--name",
        mi_name,
        "--resource-group",
        rg,
        "--location",
        location,
        "-o",
        "none",
        spinner=spinner,
    )
    spinner.text = f"Identity for the storage: {mi_name} (waiting until Azure knows it everywhere)"
    for _ in range(12):
        mi_principal_id = az(
            "identity",
            "show",
            "--name",
            mi_name,
            "--resource-group",
            rg,
            "--query",
            "principalId",
            "-o",
            "tsv",
            ignore_error=True,
        )
        if mi_principal_id:
            break
        time.sleep(5)
uami_id = (
    f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{mi_name}"
)

# B. Key Vault with separated roles: you manage the key, the identity may only use it.
with Spinner(f"Key Vault: {kv_name}"):
    az(
        "keyvault",
        "create",
        "--name",
        kv_name,
        "--resource-group",
        rg,
        "--location",
        location,
        "--enable-rbac-authorization",
        "true",
        "--enable-purge-protection",
        "true",
        "--retention-days",
        "90",
        "-o",
        "none",
    )
kv_scope = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/{kv_name}"
assign("Key Vault Crypto Officer", me, kv_scope)
assign("Key Vault Crypto Service Encryption User", mi_principal_id, kv_scope)

# C. The own key (RSA 4096).
with Spinner(f"Own key (RSA 4096): {key_name}") as spinner:
    time.sleep(15)
    az_retry(
        "keyvault",
        "key",
        "create",
        "--vault-name",
        kv_name,
        "--name",
        key_name,
        "--kty",
        "RSA",
        "--size",
        "4096",
        "-o",
        "none",
        spinner=spinner,
    )

# D. The storage, encrypted with that key, only over HTTPS, not public, and without account keys (Entra only).
with Spinner(f"Storage: {sa_name}, encrypted with that key, only over HTTPS and without account keys") as spinner:
    kv_uri = az("keyvault", "show", "--name", kv_name, "--query", "properties.vaultUri", "-o", "tsv")
    az_retry(
        "storage",
        "account",
        "create",
        "--name",
        sa_name,
        "--resource-group",
        rg,
        "--location",
        location,
        "--sku",
        "Standard_LRS",
        "--kind",
        "StorageV2",
        "--allow-blob-public-access",
        "false",
        "--min-tls-version",
        "TLS1_2",
        "--https-only",
        "true",
        "--allow-shared-key-access",
        "false",
        "--identity-type",
        "UserAssigned",
        "--user-identity-id",
        uami_id,
        "--encryption-key-source",
        "Microsoft.Keyvault",
        "--encryption-key-vault",
        kv_uri,
        "--encryption-key-name",
        key_name,
        "--encryption-services",
        "blob",
        "--key-vault-user-identity-id",
        uami_id,
        "-o",
        "none",
        spinner=spinner,
    )
with Spinner("Keeping previous versions, and 7 days to restore after deleting") as spinner:
    az_retry(
        "storage",
        "account",
        "blob-service-properties",
        "update",
        "--account-name",
        sa_name,
        "--resource-group",
        rg,
        "--enable-versioning",
        "true",
        "--enable-delete-retention",
        "true",
        "--delete-retention-days",
        "7",
        "--enable-container-delete-retention",
        "true",
        "--container-delete-retention-days",
        "7",
        "-o",
        "none",
        spinner=spinner,
    )
sa_scope = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{sa_name}"
# What HashiCorp recommends for the backend. The identity gets nothing here: Storage only uses it for the key.
assign("Storage Blob Data Contributor", me, sa_scope)
with Spinner(f"Waited {PROPAGATION_WAIT // 60} minutes until Azure knows the key and the rights everywhere") as spinner:
    spinner.text = f"Waiting {PROPAGATION_WAIT // 60} minutes until Azure knows the key and the rights everywhere"
    time.sleep(PROPAGATION_WAIT)
with Spinner(f"Container: {container}") as spinner:
    az_retry(
        "storage",
        "container",
        "create",
        "--name",
        container,
        "--account-name",
        sa_name,
        "--auth-mode",
        "login",
        "-o",
        "none",
        spinner=spinner,
    )

# E. The backend file for terraform init; one environment, so one state.
with open(BACKEND_CONF, "w", encoding="utf-8", newline="\n") as f:
    f.write(
        f'resource_group_name  = "{rg}"\nstorage_account_name = "{sa_name}"\ncontainer_name       = "{container}"\n'
        f'key                  = "terraform.tfstate"\nuse_azuread_auth     = true\n\n'
        f'subscription_id      = "{sub_id}"\ntenant_id            = "{tenant_id}"\n'
    )
ok(f"backend.conf written: {BACKEND_CONF}")

heading("🎉 Done! The door for Terraform is open.")
info("python scripts/deployment.py azure does the rest; if that started this script, it now continues by itself.")
print()
