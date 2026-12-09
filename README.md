# Cisco IOS hardening: hardening means making the number of ways to reach the control plane small enough that you can name every one

Cisco IOS hardening guides are full of commands and short on judgment. I have audited dozens of IOS estates at telcos and enterprises, and the pattern is consistent: the banners, the login block, the encrypted passwords get configured -- and the things that actually decide engagements get missed. Whether VTY lines accept a session from anywhere, whether old management protocols still listen, whether SNMP hands out the interface table to a community string unchanged since commissioning. Hardening an IOS device is really about shrinking the number of ways to reach its control plane until you can name every one of them, because edge devices are now initial-access targets rather than relays, and the history of the last several years (CVE-2023-20198 on IOS XE web management being the loudest example) is a history of forgotten management surfaces becoming fleet-wide compromises within days of disclosure.

## The VTY lines are the front door, and most estates leave it multi-lock

The `line vty 0 4` block is where access control actually lives on IOS, and it is where I start every review. The mechanics matter at the level of individual commands, because each one removes a distinct class of access: `access-class MGMT in` restricts which source IPs can even attempt a session; `transport input ssh` kills Telnet outright; `exec-timeout 5 0` stops a session from sitting open on a console or jump host; `login local` plus `local user` records beats any shared `enable` password habit. The second-order point: SSH exposure without an access-class is exposure to your entire routed interior, not just the internet. Once an attacker has any foothold inside, every VTY that accepts their source becomes a lateral movement target, and IOS credential reuse across devices is near universal because ops teams manage them from the same templates. Restricting VTY sources to the management subnet is not defense-in-depth decoration -- it deletes an entire lateral movement class:

```
line vty 0 4
 access-class MGMT-V4 in
 transport input ssh
 exec-timeout 5 0
 logging synchronous
!
ip access-list standard MGMT-V4
 permit 10.90.0.0 0.0.0.255
 deny   any log
```

The `deny any log` on the access-class is the part most templates skip, and it is the part that turns the front door into a sensor: every denied VTY attempt from the interior becomes telemetry.

## Passwords and secrets: the configuration is only as old as its weakest hash

The password storage story is a lesson in how hardening requirements lag deployed reality. Type 5 (`enable secret 5`, MD5-crypt based) was the standard for decades and is crackable at GPU speed. Type 8 (PBKDF2, `algorithm sha512` era) and type 9 (scrypt) exist on modern releases, and any device still holding type 5 -- or far worse, type 7 -- is carrying recoverable secrets. Type 7 deserves special contempt: it is a fixed-key Vigenere-style encoding, not a hash, decrypted instantly, and every `username X password 7 ...` line is plaintext with extra steps. The operational consequence: a config backup leak (TFTP server, wiki paste, subcontractor laptop) containing type 5 or type 7 values is a credential disclosure event, and most organizations treat config backups as non-sensitive. The current generation of the discipline is encryption at rest: IOS XE's `password encryption aes` plus `key config-key password-encrypt` protects type-6 secrets in the config, which is what makes a leaked `running-config` survivable. When I audit, I grep every stored config for `secret 5`, `password 7`, and `username.*secret 5` before I look at anything else, because one leaked type 7 line has historically been enough to escalate across an entire fleet given template-driven credential reuse.

## The services IOS answers by default are all reconnaissance

A fresh IOS box answers on more than SSH, and each service is a disclosure channel with a known shape. CDP announces platform, software version, and voice VLAN info to anyone on the segment. SNMP with legacy communities is the big one: one UDP 161 packet with the right community returns sysDescr (OID 1.3.6.1.2.1.1.1.0), which hands over the exact IOS version for CVE matching, and the ipRouteTable, ifTable, and TCP/UDP connection tables map your network for free. Older deployments still have `ip http server` enabled. The fixes are one-liners per service -- `no cdp run` where not needed, SNMPv3 with authPriv instead of v2c communities, `no ip http server` -- but the discipline is the point: enumerate what the device answers on and disable everything that is not a named requirement. CVE-2023-20198 was exactly this shape: a forgotten web-management surface, internet-reachable, exploited to create accounts and pull configs at scale. Verification of the current surface is two commands and most estates have never run them:

```
show ip sockets
show control-plane host open-ports
show run | include ip http|snmp-server community|cdp run
```

## CoPP and the era of the weaponized router

Control plane policing used to be about availability: rate-limit traffic to the route processor so scans and floods do not starve the device. In the current threat landscape it has a second meaning -- edge devices are initial access targets, and CoPP plus management-plane ACLs (`ip http access-class`, SNMP ACLs, `line vty` access-class) are the same idea applied to every control-plane listener. The attacker model that changed: exploit the management plane, persist on the device, watch the traffic. Persistence on network gear is no longer hypothetical -- implants in IOS images and timers on IOS XE were public reality in recent years -- which changes the integrity story too. After any suspected edge compromise, the running-config versus startup-config diff, `show archive config differences`, and verification of image hashes are part of the response, not optional hygiene. Firmware currency is a hardening control in this model: an audited IOS 15 config on a device past end-of-support is not a hardened device -- it is a museum piece with good access control.

## Verification, time, and the quiet half of the baseline

IOS configs drift -- every change window, every emergency fix, every contractor adds a line. The hardening that lasts is verified periodically with the attacker's questions: what is listening, who can log in from where, what secrets are in what format, what services are announcing themselves. Run it as a scripted sweep across the fleet (`show run | section line vty`, `show ip sockets`, `show archive config differences nvram:startup-config system:running-config`) and diff quarter over quarter, treating new answers as findings. Logging and time are the quiet half, usually skipped because they do not look like controls: NTP with authentication (`ntp server <ip> key <n>` with an `ntp authentication-key`), `service timestamps log datetime msec localtime`, and `logging host <collector>` with buffered logging as fallback give every other control its evidentiary value -- an ACL that blocked a scan, a VTY login at 3 a.m., a config change outside the change window (Event-shaped evidence exists on the IOS side too: `show archive log config all` records configuration sessions when `archive` and `log config` are enabled, and `login on-failure log` plus `login on-success log` cover the authentication trail). Without synchronized time and centralized logs, the device's own memory is both the only record and the first thing an attacker with enable privileges would alter.

| Surface | Command-level check | Failure I actually find | What it costs |
|---|---|---|---|
| VTY sources | `show run \| section line vty` + access-class | no ACL, whole routed interior | lateral movement into control plane |
| secret storage | grep configs for `secret 5` / `password 7` | type 7 on legacy user lines | instant credential recovery from any leak |
| default services | `show ip sockets` | CDP, v2c `public`-family, http server | version + topology disclosure |
| control plane | `show policy-map control-plane` | CoPP absent on edge devices | RP starvation; no rate limit on mgmt floods |
| integrity | archive log config, image hash verify | no config archive, no diff | implant persistence undetectable |

Field note: on a telco aggregation ring, every device had strong enable secrets and clean banners, and the entire audit's highest finding was that all forty routers shared one type 5 `username` line distributed by template -- a single TFTP backup with that config meant the whole ring, including the BGP session to the upstream, was one crack away. Hardening a router is not making it hard to attack; it is making the number of ways to reach its brain small enough that you can name every one -- and then instrumenting each of them, because the ones you cannot name are the ones CVE-2023-20198-shaped days are made of.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
