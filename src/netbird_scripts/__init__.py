import argparse
import os
import requests
import sys
import yaml
from sci_common.utils import fix_certifi_pem
from sci_common.vault import VaultClient

def manage_setup_keys():
    parser = argparse.ArgumentParser(description="Manage Netbird setup keys in Vault.")
    parser.add_argument("--mode", choices=["check", "update"], default="check")
    args = parser.parse_args()

    try:
        fix_certifi_pem()
    except Exception as e:
        sys.exit("Failed to fix certifi.pem: %s" % str(e))

    keys_wanted = {}

    with open("/etc/netbird/netbird_scripts.yaml") as fh:
        config = yaml.safe_load(fh)

    for entry in os.scandir("/etc/netbird/setup_keys"):
        if entry.is_file() and entry.name.endswith(".yaml"):
            with open(entry.path) as fh:
                data = yaml.safe_load(fh)
            keys_wanted[data["name"]] = data["client_name"]

    try:
        vault_client = VaultClient()
    except Exception as e:
        sys.exit("Failed to connect to Vault: %s" % str(e))

    keys_existing = vault_client.client.secrets.kv.v2.list_secrets(
        mount_point="puppet_v2",
        path="netbird_setup_keys/%s" % config["public_fqdn"]
    )
