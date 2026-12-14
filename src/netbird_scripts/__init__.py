import argparse
import json
import ldap
import os
import requests
import sys
import syslog
import yaml
from sci_common.utils import fix_certifi_pem
from sci_common.vault import VaultClient

def query_ldap_with_paging(
    ldapconn, base_dn, search_filter, attributes, output_object=None, page_size=1000
):
    """
    Get all the Active Directory results from LDAP using a paging approach.
    By default Active Directory will return 1,000 results per query before it errors out.

    From https://programtalk.com/vs2/python/2654/ad-ldap-enum/ad-ldap-enum.py/ (GPLv2)
    """

    # Method Variables
    more_pages = True
    output_array = []

    # Paging for AD LDAP Queries
    ldap_control = ldap.controls.SimplePagedResultsControl(
        True, size=page_size, cookie=""
    )

    while more_pages:
        # Query the LDAP Server
        msgid = ldapconn.search_ext(
            base_dn,
            ldap.SCOPE_SUBTREE,
            search_filter,
            attributes,
            serverctrls=[ldap_control],
        )
        (
            result_type,
            result_data,
            message_id,
            server_controls,
        ) = ldapconn.result3(msgid)

        # Append Page to Results
        for element in result_data:
            if (output_object is None) and (element[0] is not None):
                output_array.append(element[1])
            elif (output_object is not None) and (element[0] is not None):
                output_array.append(output_object(element[1]))

        # Get the page control and get the cookie from the control.
        page_controls = [
            c
            for c in server_controls
            if c.controlType == ldap.controls.SimplePagedResultsControl.controlType
        ]

        if page_controls:
            cookie = page_controls[0].cookie

        # If there is no cookie then all the pages have been retrieved.
        if not cookie:
            more_pages = False
        else:
            ldap_control.cookie = cookie

    return output_array

def get_netbird_users(config):
    try:
        result = requests.get(
            f"https://{config['public_fqdn']}/api/users",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        )
        result.raise_for_status()
        data = result.json()
    except Exception as e:
        sys.exit(f"Failed to fetch users from Netbird API: {e}")
    netbird_users = {}
    for user in data:
        if "email" not in user:
            continue
        netbird_users[user["email"]] = user
    return netbird_users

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
        result.raise_for_status()
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to create group {group_name}: {e}",
        )
        return False
    syslog.syslog(
        syslog.LOG_INFO,
        f"Created group {group_name} with peers {peer_ids} and resources {resources}",
    )
    return True

def update_netbird_group(config, group_id, group_name, peer_ids):
    try:
        result = requests.put(
            f"https://{config['public_fqdn']}/api/groups/{group_id}",
            headers={"Authorization": f"Bearer {config['api_key']}"},
            json={
                "name": group_name,
                "peers": peer_ids,
            },
        )
        result.raise_for_status()
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to update group {group_name}: {e}",
        )
        return False
    syslog.syslog(
        syslog.LOG_INFO,
        f"Updated group {group_name} with peers {peer_ids}",
    )
    return True

def get_netbird_network_resources(config):
    resources = {}
    try:
        result = requests.get(
            f"https://{config['public_fqdn']}/api/networks",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        )
        result.raise_for_status()
        for network in result.json():
            if "resources" in network:
                for resource_id in network["resources"]:
                    result = requests.get(
                        f"https://{config['public_fqdn']}/api/networks/{network['id']}/resources/{resource_id}",
                        headers={"Authorization": f"Bearer {config['api_key']}"},
                    )
                    result.raise_for_status()
                    resource = result.json()
                    if resource["type"] not in resources:
                        resources[resource["type"]] = {}
                    resources[resource["type"]][resource["name"]] = resource
    except Exception as e:
        sys.exit(f"Failed to fetch network resources from Netbird API: {e}")
    return resources

def get_netbird_policies(config):
    try:
        result = requests.get(
            f"https://{config['public_fqdn']}/api/policies",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        )
        result.raise_for_status()
        data = result.json()
    except Exception as e:
        sys.exit(f"Failed to fetch policies from Netbird API: {e}")
    netbird_policies = {}
    for policy in data:
        netbird_policies[policy["name"]] = policy
    return netbird_policies

def get_netbird_groups(config):
    try:
        result = requests.get(
            f"https://{config['public_fqdn']}/api/groups",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        )
        result.raise_for_status()
        data = result.json()
    except Exception as e:
        sys.exit(f"Failed to fetch groups from Netbird API: {e}")
    netbird_groups = {}
    for group in data:
        netbird_groups[group["name"]] = group
    return netbird_groups

def get_netbird_peers(config, type="all", index_by="id"):
    try:
        result = requests.get(
            f"https://{config['public_fqdn']}/api/peers",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        )
        result.raise_for_status()
        data = result.json()
    except Exception as e:
        sys.exit(f"Failed to fetch peers from Netbird API: {e}")
    netbird_peers = {}
    for peer in data:
        if type == "all":
            netbird_peers[peer[index_by]] = peer
        elif type == "system" and peer["user_id"] == "":
            netbird_peers[peer[index_by]] = peer
        elif type == "user" and peer["user_id"] != "":
            netbird_peers[peer[index_by]] = peer
    return netbird_peers

def netbird_policy_needs_update(actual, expected):
    if actual["description"] != expected["description"]:
        syslog.syslog(syslog.LOG_DEBUG, f"Policy description mismatch: actual={actual['description']} expected={expected['description']}")
        return True
    if not actual["enabled"]:
        syslog.syslog(syslog.LOG_DEBUG, f"Policy enabled mismatch: actual={actual['enabled']} expected={expected['enabled']}")
        return True
    if actual["rules"][0]["action"] != "accept":
        syslog.syslog(syslog.LOG_DEBUG, f"Policy action mismatch: actual={actual['rules'][0]['action']} expected=accept")
        return True
    if actual["rules"][0]["bidirectional"]:
        syslog.syslog(syslog.LOG_DEBUG, f"Policy bidirectional mismatch: actual={actual['rules'][0]['bidirectional']} expected=False")
        return True
    if not actual["rules"][0]["enabled"]:
        syslog.syslog(syslog.LOG_DEBUG, f"Policy enabled mismatch: actual={actual['rules'][0]['enabled']} expected=True")
        return True
    if actual["rules"][0]["protocol"] != expected["rules"][0]["protocol"]:
        syslog.syslog(syslog.LOG_DEBUG, f"Policy protocol mismatch: actual={actual['rules'][0]['protocol']} expected={expected['rules'][0]['protocol']}")
        return True
    if actual["rules"][0]["ports"] != expected["rules"][0]["ports"]:
        syslog.syslog(syslog.LOG_DEBUG, f"Policy ports mismatch: actual={actual['rules'][0]['ports']} expected={expected['rules'][0]['ports']}")
        return True
    if actual['rules'][0]['destinations'] is not None:
        actual_destinations = [dest['id'] for dest in actual['rules'][0]['destinations']]
        if actual_destinations != expected["rules"][0]["destinations"]:
            syslog.syslog(syslog.LOG_DEBUG, f"Policy destinations mismatch: actual={actual_destinations} expected={expected['rules'][0]['destinations']}")
            return True
    if actual['rules'][0]['sources'] is not None:
        actual_sources = [source['id'] for source in actual['rules'][0]['sources']]
        if actual_sources != expected["rules"][0]["sources"]:
            syslog.syslog(syslog.LOG_DEBUG, f"Policy sources mismatch: actual={actual_sources} expected={expected['rules'][0]['sources']}")
            return True
    if actual["rules"][0].get("destinationResource", {}) != expected["rules"][0].get("destinationResource", {}):
        syslog.syslog(syslog.LOG_DEBUG, f"Policy destinationResource mismatch: actual={actual['rules'][0]['destinationResource']} expected={expected['rules'][0]['destinationResource']}")
        return True
    if actual["rules"][0].get("sourceResource", {}) != expected["rules"][0].get("sourceResource", {}):
        syslog.syslog(syslog.LOG_DEBUG, f"Policy sourceResource mismatch: actual={actual['rules'][0]['sourceResource']} expected={expected['rules'][0]['sourceResource']}")
        return True
    return False

def netbird_group_needs_update(group, expected_peers):
    if len(expected_peers) != group["peers_count"]:
        return True
    if group["peers"] is None and len(expected_peers) > 0:
        return True
    if group["peers"] is not None:
        for peer in group["peers"]:
            if peer["id"] not in expected_peers:
                return True
    return False

def build_netbird_policy(
    name,
    description,
    protocol,
    ports,
    source_groups,
    source_host,
    source_peer,
    source_subnet,
    destination_groups,
    destination_host,
    destination_peer,
    destination_subnet,
):
    rule = {
        "name": name,
        "description": description,
        "enabled": True,
        "action": "accept",
        "bidirectional": False,
        "protocol": protocol,
    }

    if ports:
        rule["ports"] = ports

    if source_groups or destination_groups:
        groups = get_netbird_groups(config)

        if source_groups:
            source_group_ids = [groups[group]["id"] for group in source_groups if group in groups]
            rule["sources"] = source_group_ids

        if destination_groups:
            destination_group_ids = [groups[group]["id"] for group in destination_groups if group in groups]
            rule["destinations"] = destination_group_ids

    if source_host or source_peer or source_subnet or destination_host or destination_peer or destination_subnet:
        network_resources = get_netbird_network_resources(config)

        if source_host:
            rule["sourceResource"] = {
                "type": "host",
                "id": network_resources["host"][source_host]["id"],
            }
        elif source_peer:
            rule["sourceResource"] = {
                "type": "peer",
                "id": network_resources["peer"][source_peer]["id"],
            }
        elif source_subnet:
            rule["sourceResource"] = {
                "type": "subnet",
                "id": network_resources["subnet"][source_subnet]["id"],
            }

        if destination_host:
            rule["destinationResource"] = {
                "type": "host",
                "id": network_resources["host"][destination_host]["id"],
            }
        elif destination_peer:
            rule["destinationResource"] = {
                "type": "peer",
                "id": network_resources["peer"][destination_peer]["id"],
            }
        elif destination_subnet:
            rule["destinationResource"] = {
                "type": "subnet",
                "id": network_resources["subnet"][destination_subnet]["id"],
            }

    return {
        "name": name,
        "description": description,
        "enabled": True,
        "rules": [rule],
    }

def update_netbird_policy(config, policy_id, policy):
    try:
        result = requests.put(
            f"https://{config['public_fqdn']}/api/policies/{policy_id}",
            headers={"Authorization": f"Bearer {config['api_key']}"},
            json=policy
        )
        result.raise_for_status()
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to update policy {policy['name']}: {e}",
        )
        return False
    syslog.syslog(
        syslog.LOG_INFO,
        f"Updated policy {policy['name']} with config {json.dumps(policy)}",
    )
    return True

def create_netbird_policy(config, policy):
    try:
        result = requests.post(
            f"https://{config['public_fqdn']}/api/policies",
            headers={"Authorization": f"Bearer {config['api_key']}"},
            json=policy
        )
        result.raise_for_status()
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to create policy {policy['name']}: {e}",
        )
        return False
    syslog.syslog(
        syslog.LOG_INFO,
        f"Created policy {policy['name']} with config {json.dumps(policy)}",
    )
    return True

def get_ldap_group_members(ldapconn, config, group_name):
    group_dn = f"cn={group_name},{config['ldap_groups_ou']}"
    try:
        result = query_ldap_with_paging(
            ldapconn,
            config['ldap_users_ou'],
            f"(&(objectClass=inetOrgPerson)(memberOf={group_dn})(mail=*))",
            ["uid", "mail"],
        )
    except Exception as e:
        sys.exit(f"Failed to search LDAP: {e}")
    users = {}
    for entry in result:
        if "mail" in entry:
            users[entry["mail"][0].decode("utf-8")] = entry["uid"][0].decode("utf-8")
    return users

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
        result.raise_for_status()
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to create group {group_name}: {e}",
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

def manage_setup_keys():
    global config
    setup()

    parser = argparse.ArgumentParser(description="Manage Netbird setup keys in Vault.")
    parser.add_argument("--mode", choices=["check", "update"], default="check")
    args = parser.parse_args()

    try:
        fix_certifi_pem()
    except Exception as e:
        sys.exit("Failed to fix certifi.pem: %s" % str(e))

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
                    sys.stderr.write("Failed to create setup key %s: %s" % (data["name"], str(e)))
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

def setup():
    global config

    try:
        with open("/etc/netbird/netbird_scripts.yaml") as fh:
            config = yaml.safe_load(fh)
    except Exception as e:
        sys.exit(f"Failed to load config: {e}")

def setup_ldap():
    global ldapconn

    try:
        ldap.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)
        ldap.set_option(ldap.OPT_X_TLS_CACERTFILE, "/etc/ssl/certs/ca-certificates.crt")
        ldapconn = ldap.initialize(f"ldaps://{config['ldap_hostname']}:636")
        ldapconn.set_option(ldap.OPT_REFERRALS, 0)
        ldapconn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        ldapconn.simple_bind_s(config['ldap_username'], config['ldap_password'])
    except Exception as e:
        sys.exit(f"Failed to connect to LDAP server: {e}")

def delete_netbird_policy(config, policy_id):
    try:
        result = requests.get(
            f"https://{config['public_fqdn']}/api/policies/{policy_id}",
            headers={"Authorization": f"Bearer {config['api_key']}"}
        )
        result.raise_for_status()
        policy = result.json()
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to fetch policy {policy_id} from Netbird API: {e}",
        )
        return False

    try:
        result = requests.delete(
            f"https://{config['public_fqdn']}/api/policies/{policy_id}",
            headers={"Authorization": f"Bearer {config['api_key']}"}
        )
        result.raise_for_status()
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to delete policy {policy['name']} with ID {policy_id}: {e}",
        )
        return False

    syslog.syslog(
        syslog.LOG_INFO,
        f"Deleted policy with ID {policy_id} and config {json.dumps(policy)}",
    )
    return True

def manage_policies():
    global config

    setup()

    netbird_policies = get_netbird_policies(config)
    for entry in os.scandir("/etc/netbird/policies"):
        if entry.is_file() and entry.name.endswith(".yaml"):
            try:
                with open(entry.path) as fh:
                    data = yaml.safe_load(fh)
            except Exception as e:
                sys.stderr.write(f"Failed to load policy file {entry.path}: {e}\n")
                continue

            policy = build_netbird_policy(**data)
            if data["name"] in netbird_policies:
                if netbird_policy_needs_update(netbird_policies[data["name"]], policy):
                    update_netbird_policy(config, netbird_policies[data["name"]]["id"], policy)
                del(netbird_policies[data["name"]])
            else:
                create_netbird_policy(config, policy)

    if config["enforce_policies"]:
        for policy_name, policy in netbird_policies.items():
            syslog.syslog(
                syslog.LOG_INFO,
                f"Deleting policy {policy_name} with ID {policy['id']} as it is not defined in /etc/netbird/policies",
            )
            delete_netbird_policy(config, policy["id"])

def manage_sys_groups():
    global config

    setup()

    netbird_peers = get_netbird_peers(config, "system", "name")
    netbird_groups = get_netbird_groups(config)
    for entry in os.scandir("/etc/netbird/groups"):
        if entry.is_file() and entry.name.endswith(".yaml"):
            group_peers = []
            try:
                with open(entry.path) as fh:
                    data = yaml.safe_load(fh)
            except Exception as e:
                sys.stderr.write(f"Failed to load group file {entry.path}: {e}\n")
                continue
            for peer_name in data["members"]:
                if peer_name in netbird_peers:
                    group_peers.append(netbird_peers[peer_name]["id"])
            if data["name"] in netbird_groups:
                if netbird_group_needs_update(netbird_groups[data["name"]], group_peers):
                    update_netbird_group(config, netbird_groups[data["name"]]["id"], data["name"], group_peers)
            else:
                create_netbird_group(config, data["name"], group_peers)

def manage_user_groups():
    global config
    global ldapconn

    setup()
    setup_ldap()

    netbird_groups = get_netbird_groups(config)
    netbird_users_by_email = get_netbird_users(config)
    netbird_peers = get_netbird_peers(config, "user")
    ldap_groups = config.get("ldap_sync_groups", [])
    user_peers = {}
    for peer_id, peer in netbird_peers.items():
        if peer["user_id"] not in user_peers:
            user_peers[peer["user_id"]] = []
        user_peers[peer["user_id"]].append(peer_id)

    for group_name in ldap_groups:
        group_peers = []
        group_users = get_ldap_group_members(ldapconn, config, group_name)
        for user_email, _ in group_users.items():
            if user_email in netbird_users_by_email:
                if netbird_users_by_email[user_email]["id"] in user_peers:
                    group_peers.extend(user_peers[netbird_users_by_email[user_email]["id"]])
        if group_name in netbird_groups:
            if netbird_group_needs_update(netbird_groups[group_name], group_peers):
                update_netbird_group(config, netbird_groups[group_name]["id"], group_name, group_peers)
        else:
            create_netbird_group(config, group_name, group_peers)

def manage_users():
    global config
    global ldapconn

    setup()
    setup_ldap()

    valid_users = get_ldap_group_members(ldapconn, config, config['ldap_access_group'])
    for user_email, user in get_netbird_users(config).items():
        if user["pending_approval"]:
            if user_email in valid_users:
                try:
                    result = requests.post(
                        f"https://{config['public_fqdn']}/api/users/{user['id']}/approve",
                        headers={"Authorization": f"Bearer {config['api_key']}"},
                    )
                    result.raise_for_status()
                except Exception as e:
                    syslog.syslog(
                        syslog.LOG_ERR,
                        f"Failed to approve user {user['email']}: {e}",
                    )
                    continue
                syslog.syslog(
                    syslog.LOG_INFO,
                    f"User {user['email']} ({valid_users[user['email']]}) access approved",
                )
            else:
                syslog.syslog(
                    syslog.LOG_WARNING,
                    f"User {user['email']} is pending approval but not in LDAP access group",
                )
