# Cisco IOS Hardening Guide

Network devices are the least-patched, longest-lived, most privileged systems in most estates, and their hardening is usually the least verified. This guide pairs every hardening step with the command that proves enforcement on the running device, written from an assessor's perspective after years of finding the same five gaps on fleets that were "compliant" on paper.

## Where IOS hardening actually fails

The failures are consistent enough to list from memory. Type 7 passwords still present in running-config, reversible on the spot and an instant finding; the fix is type 8 or 9 hashes plus a credential rotation, because the type 7 string has already left the building in config backups. SNMP v2c with community strings shared across the fleet, sometimes the vendor default, sometimes a "read-only is fine" community that in fact reads interface maps, ARP tables, routing state, and connection tables. vty lines with no access class, reachable from any internal source. Logs going nowhere: no collector, no timestamps, no retention, so the device records its own compromise for nobody. None of these are exotic; all of them are on fleets passing annual audits, because the audit checked the policy, not the device.

## Management plane

SSH version 2 only, telnet disabled, ACLs on every vty line, exec-timeout on every line, and a local fallback account for when AAA or the network fails. AAA with TACACS+ preferred for administrative access so command accounting exists; RADIUS is fine for network access but TACACS+ gives per-command authorization that matters when you later need to answer who changed what. I verify with `show run | section line vty` and `show ip ssh`, and I test from an unauthorized source to prove the ACL, because a wrong-direction ACL is the classic silent failure.

## Control plane and services

A CoPP policy baseline protects the route processor from both attacks and scanner storms, and I check it exists and has been reviewed since the day it was templated. The disable list is short and non-negotiable: http server, cdp where not needed, finger, bootp, mop, and any service nobody can name an owner for. NTP to authenticated internal sources, because certificate validation and log correlation both stand on time. Logging to a dedicated collector with sequence numbers and timestamps, at informational level on internet-facing devices, with a retention statement in the report because log findings without retention guidance get closed as "monitoring ticket" and forgotten.

## SNMP and routing

SNMP is v3 authPriv only, ACL-restricted to monitoring hosts, with no write communities anywhere and views restricted to the OIDs monitoring actually consumes. When I find v2c in use, I report it as a cleartext credential exposure, not a version preference, and I quote what the enumeration leaked from the device as evidence. Routing hardening: TTL security on eBGP sessions, prefix-list discipline, MD5 or keyed digest where the platform requires it, and passive-interface defaults so a misconfigured interface does not advertise into the wrong segment. L2 edge on user-facing ports: BPDU guard, port security, DHCP snooping, and dynamic ARP inspection, because the internal attacker's first move is often a laptop and a cable.

## Verification-first format

Every section of the guide follows one format: the hardening configuration, then the `show` commands that verify enforcement, then the log events that should appear when someone attempts to bypass it. This is deliberate. Hardening guides that only show config get implemented once; guides that show verification get re-checked, and re-checking is what survives staff turnover. The commands run under read-only accounts and none of them alter device state, which matters when the assessment runs on a production core.

## Common findings and their fixes

The four findings named at the top come with four fixes: credential rotation with hashed storage, SNMPv3 authPriv migration with a per-device cutover plan (see the SNMPv3 deployment guide in this profile), vty access classes with a documented source list, and log shipping with a collector and a test event. I reference CIS Cisco IOS Benchmark IDs per control so remediation maps to the standard auditors already track.

## Scope and authorization

All verification commands are read-only and intended for devices you are authorized to assess, with enforcement testing (source-spoofed ACL checks) only inside approved change windows on production networks. Hardening changes belong to the device owner's change process, not the assessor's session.