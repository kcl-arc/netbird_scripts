import os
import subprocess
import sys
import yaml

BACKUP_DIR = "/srv/netbird_backup"

def main():
    try:
        with open("/etc/netbird/netbird_scripts.yaml") as fh:
            config = yaml.safe_load(fh)
    except Exception as e:
        sys.exit(f"Failed to load config: {e}")

    os.environ["NETBIRD_TOKEN"] = config["api_key"]
    subprocess.run([
        "netbird_sync",
        "--api-url", "https://%s" % config["public_fqdn"],
        "--repo", BACKUP_DIR,
    ])
    subprocess.run(["git", "-C", BACKUP_DIR, "push"])
