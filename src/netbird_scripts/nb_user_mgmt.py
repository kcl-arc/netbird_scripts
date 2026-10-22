import ldap
import requests
import sys
import syslog
import yaml

ldapconn = None
config = None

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
        data = requests.get(
            f"https://{config['public_fqdn']}/api/users",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        ).json()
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
    except Exception as e:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to update group {group_name} via Netbird API: {e}",
        )
        return False
    if result.status_code != 200:
        syslog.syslog(
            syslog.LOG_ERR,
            f"Failed to update group {group_name} via Netbird API: {result.text}",
        )
        return False
    syslog.syslog(
        syslog.LOG_INFO,
        f"Updated group {group_name} with peers {peer_ids}",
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

def get_netbird_peers(config):
    try:
        data = requests.get(
            f"https://{config['public_fqdn']}/api/peers",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        ).json()
    except Exception as e:
        sys.exit(f"Failed to fetch peers from Netbird API: {e}")
    netbird_peers = {}
    for peer in data:
        netbird_peers[peer["id"]] = peer
    return netbird_peers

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


def setup():
    global config
    global ldapconn

    try:
        with open("/etc/netbird/netbird_scripts.yaml") as fh:
            config = yaml.safe_load(fh)
    except Exception as e:
        sys.exit(f"Failed to load config: {e}")

    try:
        ldap.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)
        ldap.set_option(ldap.OPT_X_TLS_CACERTFILE, "/etc/ssl/certs/ca-certificates.crt")
        ldapconn = ldap.initialize(f"ldaps://{config['ldap_hostname']}:636")
        ldapconn.set_option(ldap.OPT_REFERRALS, 0)
        ldapconn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        ldapconn.simple_bind_s(config['ldap_username'], config['ldap_password'])
    except Exception as e:
        sys.exit(f"Failed to connect to LDAP server: {e}")

def manage_groups():
    global config
    global ldapconn

    setup()

    netbird_groups = get_netbird_groups(config)
    netbird_users_by_email = get_netbird_users(config)
    netbird_peers = get_netbird_peers(config)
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

    valid_users = get_ldap_group_members(ldapconn, config, config['ldap_access_group'])
    for user_email, user in get_netbird_users(config).items():
        if user["pending_approval"]:
            if user_email in valid_users:
                try:
                    result = requests.post(
                        f"https://{config['public_fqdn']}/api/users/{user['id']}/approve",
                        headers={"Authorization": f"Bearer {config['api_key']}"},
                    )
                    if result.status_code != 200:
                        syslog.syslog(
                            syslog.LOG_ERR,
                            f"Failed to approve user {user['email']}: {result.text}",
                        )
                        continue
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
