#!/usr/bin/env python3
# cisco-ios-hardening-poc.py -- offline IOS running-config auditor.
# LAB-ONLY: parses an embedded running-config fixture shaped like a real
# export. No devices are contacted; output is print-only.
#
# Scope:         safe. Fixture config below; nothing leaves the process.
# What it proves:
#   1. The named-doors ledger: count every authentication-bearing path into
#      the control plane (VTY sets, console/aux, HTTP(S), SNMP communities).
#   2. Secret-format audit: flag type 5 / type 7 "hashes" and reward type 8/9.
#   3. Service surface: flag telnet transport, missing access-class, v2c
#      communities, `ip http server`, and `cdp run`.
# Expected output: a per-door ledger and lines like
#   SUMMARY: 6 doors named (target 3), 3 weak-secret lines, 11 service findings
# Run: python cisco-ios-hardening-poc.py [config-file]
#      (with no argument, audits the embedded fixture below)

import re
import sys

CONFIG = """
hostname agg-rtr-01
enable secret 5 $1$AbCd$EfGhIjKlMnOpQrStUvWxw/
username ops secret 5 $1$ZtUv$WxRqPoNmLkJiHgFeDcBa00
username legacy password 7 08224F40081D0A1A1B
snmp-server community public RO
snmp-server community telco-mgmt RW
ip http server
cdp run
line con 0
 exec-timeout 5 0
line vty 0 4
 transport input telnet ssh
 exec-timeout 5 0
login local
line vty 5 10
 exec-timeout 5 0
login local
"""

DOOR_TARGET = 3

def audit():
    doors = []          # (door, finding) -- every auth-bearing path
    findings = []
    # --- VTY lines: each line set is a door; transport + ACL decide its state
    vty_blocks = re.findall(r"line vty (\d+ \d+)\n((?: .*\n|\n)*)", CONFIG)
    for rng, body in vty_blocks:
        transport = "telnet+ssh" if "transport input telnet" in body else \
                    ("ssh" if "transport input ssh" in body else "default(telnet)")
        acl = re.search(r"access-class (\S+) in", body)
        doors.append(("vty %s (%s)" % (rng, transport), acl.group(1) if acl else None))
        if "telnet" in transport:
            findings.append("telnet accepted on vty %s -- kill with "
                            "'transport input ssh'" % rng)
        if not acl:
            findings.append("vty %s has no access-class -- whole routed "
                            "interior can attempt login" % rng)
    # --- console/aux
    if "line con 0" in CONFIG:
        doors.append(("console", None))
    if "line aux 0" in CONFIG:
        doors.append(("aux", None))
    # --- HTTP listeners
    if re.search(r"^ip http server", CONFIG, re.M):
        doors.append(("http server", None))
        findings.append("ip http server enabled -- the CVE-2023-20198-class "
                        "surface; 'no ip http server'")
    if re.search(r"^ip http secure-server", CONFIG, re.M):
        doors.append(("https server", None))
    # --- SNMP communities: each is a door (and v2c is a finding)
    for m in re.finditer(r"snmp-server community (\S+) (RO|RW)", CONFIG):
        doors.append(("snmp v2c '%s' (%s)" % (m.group(1), m.group(2)), None))
        findings.append("snmp v2c community '%s' (%s) -- replace with SNMPv3 "
                        "authPriv from collector subnet only"
                        % (m.group(1), m.group(2)))
    # --- secret formats
    weak = 0
    for line in CONFIG.splitlines():
        if re.search(r"secret 5 \$", line):
            findings.append("type 5 (MD5-crypt) secret -- crackable at GPU "
                            "speed; migrate to type 8/9")
            weak += 1
        if re.search(r"password 7 ", line):
            findings.append("type 7 'password' -- reversible encoding, not a "
                            "hash; decrypt instantly")
            weak += 1
        if re.search(r"secret [89] \$", line):
            print("    [OK] strong secret format found (%s)" % line.split()[0])
    if re.search(r"^cdp run", CONFIG, re.M):
        findings.append("cdp run globally enabled -- platform/version "
                        "disclosure to the segment")
    # --- report
    print("[1] named-doors ledger (target <= %d per device)" % DOOR_TARGET)
    for door, acl in doors:
        state = "instrumented" if acl else "OPEN"
        print("    %-28s %s%s" % (door, "acl=%s " % acl if acl else "",
                                  state))
    print("[2] service/secret findings")
    for f in findings:
        print("    FINDING %s" % f)
    return doors, findings, weak

def main():
    print("=== cisco-ios-hardening-poc -- offline config audit, lab-only ===\n")
    global CONFIG
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
            CONFIG = fh.read()
    doors, findings, weak = audit()
    print("\n--- SUMMARY ---")
    print("SUMMARY: %d doors named (target %d), %d weak-secret lines, "
          "%d service findings" % (len(doors), DOOR_TARGET, weak, len(findings)))

if __name__ == "__main__":
    main()
