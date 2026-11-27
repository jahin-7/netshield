#!/usr/bin/env python3
"""Test-only: configure the Wazuh agent container.

usage: configure-agent.py MANAGER_ADDRESS
Points the agent at the manager, monitors only /monitored in real time, and
turns active response OFF (the manager could not tell this agent to do anything).
"""
import re
import sys

addr = sys.argv[1]
path = "/var/ossec/etc/ossec.conf"
conf = open(path).read()
conf = conf.replace("<address>MANAGER_IP</address>", f"<address>{addr}</address>")
conf = re.sub(r"<directories>/etc,/usr/bin,/usr/sbin</directories>\s*<directories>/bin,/sbin,/boot</directories>",
              '<directories realtime="yes" check_all="yes">/monitored</directories>', conf)
conf, n = re.subn(r"(<active-response>\s*<disabled>)no(</disabled>)", r"\1yes\2", conf)
if n != 1 or "/monitored" not in conf:
    sys.exit("unexpected default agent configuration")
open(path, "w").write(conf)
