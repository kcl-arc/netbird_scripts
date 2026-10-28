import argparse
import os
import requests
import sys
import syslog
import yaml
from sci_common.utils import fix_certifi_pem
from sci_common.vault import VaultClient

def create_netbird_group(config, group_name, peer_ids, resources=[]):
    try:
        result = requests.post(
            f"https://{config['public_fqdn']}/api/groups",
            headers={"Authorization": f"Bearer {config['api_key']}"},
            json={
                "name": group_name,
                "peers": peer_ids,
                "resources": resources,
            },
        )
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to create group {group_name} via Netbird API: {e}",
        )
        return False
    if result.status_code != 200:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to create group {group_name} via Netbird API: {result.text}",
        )
        return False
    syslog.syslog(
        syslog.LOG_INFO,
        f"Created group {group_name} with peers {peer_ids} and resources {resources}",
    )
    return True

def get_netbird_groups(config):
    try:
        data = requests.get(
            f"https://{config['public_fqdn']}/api/groups",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        ).json()
    except Exception as e:
        sys.exit(f"Failed to fetch groups from Netbird API: {e}")
    netbird_groups = {}
    for group in data:
        netbird_groups[group["name"]] = group
    return netbird_groups

def main():
    parser = argparse.ArgumentParser(description="Manage Netbird setup keys in Vault.")
    parser.add_argument("--mode", choices=["check", "update"], default="check")
    args = parser.parse_args()

    try:
        fix_certifi_pem()
    except Exception as e:
        sys.exit("Failed to fix certifi.pem: %s" % str(e))

    with open("/etc/netbird/netbird_scripts.yaml") as fh:
        config = yaml.safe_load(fh)

    try:
        vault_client = VaultClient()
    except Exception as e:
        sys.exit("Failed to connect to Vault: %s" % str(e))

    keys_existing = []
    try:
        keys_existing = vault_client.client.secrets.kv.v2.list_secrets(
            mount_point=config["vault_mount_point"],
            path=config["vault_setup_keys_path"]
        )["data"]["keys"]
    except Exception as e:
        sys.exit("Failed to list existing keys in Vault: %s" % str(e))

    netbird_groups = get_netbird_groups(config)

    for entry in os.scandir("/etc/netbird/setup_keys"):
        if entry.is_file() and entry.name.endswith(".yaml"):
            with open(entry.path) as fh:
                data = yaml.safe_load(fh)

            if data["name"] not in keys_existing:
                if args.mode == "check":
                    sys.exit("Setup key %s is missing in Vault." % data["name"])
                if len(data.get("auto_groups", [])) > 0:
                    for group in data["auto_groups"]:
                        if group not in netbird_groups:
                            create_netbird_group(config, group, [])
                            netbird_groups = get_netbird_groups(config)
                try:
                    result = requests.post(
                        "https://%s/api/setup-keys" % config["public_fqdn"],
                        headers={"Authorization": "Bearer %s" % config["api_key"]},
                        json={
                            "name": data["name"],
                            "type": data.get("type", "one-off"),
                            "expires_in": data.get("expires_in", 84000),
                            "auto_groups": [netbird_groups[group]["id"] for group in data.get("auto_groups", []) if group in netbird_groups],
                            "usage_limit": data.get("usage_limit", 1),
                        },
                    )
                    result.raise_for_status()
                except Exception as e:
                    sys.stderr.write("Failed to create setup key %s via Netbird API: %s" % (data["name"], str(e)))
                    continue

                try:
                    vault_client.store_v2_secret(
                        mount_point=config["vault_mount_point"],
                        path="%s/%s" % (config["vault_setup_keys_path"], data["name"]),
                        secret=result.json(),
                    )
                except Exception as e:
                    sys.stderr.write("Failed to store setup key %s in Vault: %s" % (data["name"], str(e)))
                    continue
