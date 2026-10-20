import kclnb
import ldap
import requests
import sys
import syslog
import yaml

ldapconn = None
config = None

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

    netbird_groups = kclnb.get_netbird_groups(config)
    netbird_users_by_email = kclnb.get_netbird_users(config)
    netbird_peers = kclnb.get_netbird_peers(config)
    ldap_groups = config.get("ldap_sync_groups", [])
    user_peers = {}
    for peer_id, peer in netbird_peers.items():
        if peer["user_id"] not in user_peers:
            user_peers[peer["user_id"]] = []
        user_peers[peer["user_id"]].append(peer_id)

    for group_name in ldap_groups:
        group_peers = []
        group_users = kclnb.get_ldap_group_members(ldapconn, config, group_name)
        for user_email, _ in group_users.items():
            if user_email in netbird_users_by_email:
                if netbird_users_by_email[user_email]["id"] in user_peers:
                    group_peers.extend(user_peers[netbird_users_by_email[user_email]["id"]])
        if group_name in netbird_groups:
            if kclnb.netbird_group_needs_update(netbird_groups[group_name], group_peers):
                kclnb.update_netbird_group(config, netbird_groups[group_name]["id"], group_name, group_peers)
        else:
            kclnb.create_netbird_group(config, group_name, group_peers)

def manage_users():
    global config
    global ldapconn

    setup()

    valid_users = kclnb.get_ldap_group_members(ldapconn, config, config['ldap_access_group'])
    for user_email, user in kclnb.get_netbird_users(config).items():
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
