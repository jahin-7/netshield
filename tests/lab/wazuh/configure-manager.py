#!/usr/bin/env python3
"""Test-only: configure the Wazuh manager container.

usage: configure-manager.py SECRET HOOK_URL
Adds the NetShield integration (forwarding only the rule groups NetShield keeps), turns active response off explicitly and makes
the manager notice a stopped agent within seconds instead of minutes.
"""
import re
import sys

secret, hook = sys.argv[1:3]
path = "/var/ossec/etc/ossec.conf"
conf = open(path).read()
conf = re.sub(r"<agents_disconnection_time>[^<]*</agents_disconnection_time>",
              "<agents_disconnection_time>20s</agents_disconnection_time>", conf)
block = f"""
  <integration>
    <name>custom-netshield</name>
    <hook_url>{hook}</hook_url>
    <api_key>{secret}</api_key>
    <level>3</level>
    <group>syscheck,rootcheck,authentication_failed,authentication_failures</group>
    <alert_format>json</alert_format>
  </integration>

  <active-response>
    <disabled>yes</disabled>
  </active-response>
"""
idx = conf.rindex("</ossec_config>")
open(path, "w").write(conf[:idx] + block + conf[idx:])
