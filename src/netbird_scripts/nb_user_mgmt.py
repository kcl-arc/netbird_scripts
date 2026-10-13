#!/usr/bin/python3
import ldap
import requests
import sys
import syslog
import yaml

ldapconn = None

def query_ldap_with_paging(
    base_dn, search_filter, attributes, output_object=None, page_size=1000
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

def main():
    global ldapconn

    try:
        with open("/etc/netbird/netbird_scripts.yaml") as fh:
            config = yaml.safe_load(fh)
    except Exception as e:
        sys.exit(f"Failed to load config: {e}")

    try:
        netbird_users = requests.get(
            f"https://{config['public_fqdn']}/api/users",
            headers={"Authorization": f"Bearer {config['api_key']}"},
        ).json()
    except Exception as e:
        sys.exit(f"Failed to fetch users from Netbird API: {e}")

    try:
        ldap.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)
        ldap.set_option(ldap.OPT_X_TLS_CACERTFILE, "/etc/ssl/certs/ca-certificates.crt")
        ldapconn = ldap.initialize(f"ldaps://{config['ldap_hostname']}:636")
        ldapconn.set_option(ldap.OPT_REFERRALS, 0)
        ldapconn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        ldapconn.simple_bind_s(config['ldap_username'], config['ldap_password'])
    except Exception as e:
        sys.exit(f"Failed to connect to LDAP server: {e}")

    try:
        result = query_ldap_with_paging(
            config['ldap_users_ou'],
            f"(&(objectClass=inetOrgPerson)(memberOf={config['ldap_access_group']})(mail=*))",
            ["uid", "mail"],
        )
    except Exception as e:
        sys.exit(f"Failed to search LDAP: {e}")

    valid_users = {}
    for entry in result:
        if "mail" in entry:
            valid_users[entry["mail"][0].decode("utf-8")] = entry["uid"][0].decode("utf-8")

    for user in netbird_users:
        if user["pending_approval"]:
            if user["email"] in valid_users:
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
