# Cisco IOS hardening: make the number of ways to reach the brain nameable

Forty routers, one type 5 `username` line, distributed by template. That was the highest finding of an otherwise clean telco aggregation ring -- every device had strong enable secrets and polished banners, and one leaked TFTP backup of any config would have put the whole ring, including the BGP session to the upstream, one crack away. I have audited dozens of IOS estates at telcos and enterprises, and the pattern is consistent: the banners, the login block, the encrypted passwords get configured -- and the things that actually decide engagements get missed. Whether VTY lines accept a session from anywhere, whether old management protocols still listen, whether SNMP hands out the interface table to a community string unchanged since commissioning. Hardening an IOS device is really about shrinking the number of ways to reach its control plane until you can name every one of them, because edge devices are now initial-access targets rather than relays, and the history of the last several years (CVE-2023-20198 on IOS XE web management being the loudest example) is a history of forgotten management surfaces becoming fleet-wide compromises within days of disclosure.

## The named-doors ledger: the model the hardening serves

Here is the frame I audit against, and it converts a 400-line config into one number: call it the named-doors ledger. For each device, list every distinct way an authentication-bearing packet or a management protocol can reach the control plane -- each VTY line set with its source restrictions, the console, the aux port, each HTTP/HTTPS listener, each SNMP community and its permitted sources, each management protocol that answers (SSH, Telnet, NETCONF, RESTCONF, TFTP servicing), and each CoPP-exempt class. The hardening target is not "good configuration," it is a ledger short enough to name and each door instrumented. A clean IOS estate should end up with something like three doors per device: SSH from one management subnet, SNMPv3 from one collector subnet, and nothing else. The estates I actually audit carry eight to fifteen doors per device, and the difference between the two numbers is precisely the attack surface that CVE-2023-20198-class disclosures turn into fleet incidents overnight. The ledger does a second job the config review never does: it makes the tradeoffs explicit and comparable across devices, so "is this door supposed to exist" becomes a question with an owner instead of a line item nobody scores. When I hand the ledger to a client, the almost universal reaction is that two or three of the doors have no explanation -- and an unnamed door on an edge router is not a finding, it is the finding waiting for its CVE.

## The VTY lines are the front door

The `line vty 0 4` block is where access control actually lives on IOS, and it is where I start every review. The mechanics matter at the level of individual commands, because each one removes a distinct class of access: `access-class MGMT in` restricts which source IPs can even attempt a session; `transport input ssh` kills Telnet outright; `exec-timeout 5 0` stops a session from sitting open on a console or jump host; `login local` plus `local user` records beats any shared `enable` password habit.

And the point that most templates miss entirely: SSH exposure without an access-class is exposure to your entire routed interior, not just the internet. Once an attacker has any foothold inside, every VTY that accepts their source becomes a lateral movement target, and IOS credential reuse across devices is near universal because ops teams manage them from the same templates. Restricting VTY sources to the management subnet is not defense-in-depth decoration -- it deletes an entire lateral movement class:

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

## The line most templates skip

The `deny any log` on the access-class is the part most templates skip. It is also the part that turns the front door into a sensor: every denied VTY attempt from the interior becomes telemetry.

## Passwords and secrets: the configuration is only as old as its weakest hash

The password storage story is a lesson in how hardening requirements lag deployed reality. Type 5 (`enable secret 5`, MD5-crypt based) was the standard for decades and is crackable at GPU speed. Type 8 (PBKDF2, `algorithm sha512` era) and type 9 (scrypt) exist on modern releases, and any device still holding type 5 -- or far worse, type 7 -- is carrying recoverable secrets. Type 7 deserves special contempt: it is a fixed-key Vigenere-style encoding, not a hash, decrypted instantly. The honest arithmetic on the hash formats, because it decides the whole severity story: type 5 is MD5-crypt with 5,000 iterations -- hashcat mode 500 on a modern GPU rig runs in the billions of candidates per second, which turns a human-chosen router password into minutes and a random 20-character one into geologic time. Type 8 (PBKDF2-SHA512, 20,000-ish iterations as implemented) and type 9 (scrypt, memory-hard) multiply the per-candidate cost by orders of magnitude, which is exactly what you want from a format whose threat model is "config backup leaked." The operational consequence: a config backup leak (TFTP server, wiki paste, subcontractor laptop) containing type 5 or type 7 values is a credential disclosure event, and most organizations treat config backups as non-sensitive. The current generation of the discipline is encryption at rest: IOS XE's `password encryption aes` plus `key config-key password-encrypt` protects type-6 secrets in the config, which is what makes a leaked `running-config` survivable. When I audit, I grep every stored config for `secret 5` and `password 7` before I look at anything else, because one leaked type 7 line has historically been enough to escalate across an entire fleet given template-driven credential reuse.

## The services IOS answers by default are all reconnaissance

A fresh IOS box answers on more than SSH -- what exactly does it answer on? Each service is a disclosure channel with a known shape. CDP announces platform, software version, and voice VLAN info to anyone on the segment. SNMP with legacy communities is the big one: one UDP 161 packet with the right community returns sysDescr (OID 1.3.6.1.2.1.1.1.0), which hands over the exact IOS version for CVE matching, and the ipRouteTable, ifTable, and TCP/UDP connection tables map your network for free. Older deployments still have `ip http server` enabled. The fixes are one-liners per service -- `no cdp run` where not needed, SNMPv3 with authPriv instead of v2c communities, `no ip http server` -- but the discipline is the point: enumerate what the device answers on and disable everything that is not a named requirement. CVE-2023-20198 was exactly this shape: a forgotten web-management surface, internet-reachable, exploited to create accounts and pull configs at scale. Verification of the current surface is two commands and most estates have never run them:

```
show ip sockets
show control-plane host open-ports
show run | include ip http|snmp-server community|cdp run
```

## The operator decision path: which door you close first, and which you open by accident

Fork one, reviewing a mixed-generation fleet: push type 8/9 secrets fleet-wide first, or close VTY sources first? The tempting option is the secrets upgrade -- it is the finding everyone understands, and "stronger hashes" sounds like progress. Wrong turn on an exposed estate: hash strength only matters after your config leaks, while an unrestricted VTY matters on Tuesday, when any interior foothold walks straight in. Access-class first, hash format second -- the door you restrict is worth more than the lock you upgrade, until every door is named. Fork two, the quieter trap: the client asks for SNMPv3 deployment "everywhere next quarter," and the tempting option is to enable it broadly alongside the legacy v2c communities for compatibility. Wrong turn -- the compatibility communities keep every door you were closing open, and the v3 deployment becomes decoration; the correct sequencing is v3 deployed and verified per device, then v2c communities removed in the same window. Fork three, the one that bites: you deploy CoPP with aggressive rate limits and the NOC starts losing SSH sessions during incidents. The tempting option is to loosen CoPP globally. Wrong turn -- CoPP exists precisely for the moment the device is under flood, which is also when you need management the most; the correct fix is classifying your own management traffic into a guaranteed class (`match access-group` for the mgmt subnet into a priority class) and rate-limiting the unknown rest. I have seen two production outages caused by hardening projects and both were CoPP deployments that starved their own operators.

## Opsec and cost accounting: what each audit probe costs

The audit itself is offensive technique, and its probes should be priced. SNMP community probing: UDP, stateless, and on most networks entirely unlogged -- a dictionary of 50 communities against one device is 50 packets and, if a community hits, sysDescr hands over the version for free; this is the quietest and highest-yield probe in the kit, which is why I run it first. Version fingerprinting via banners and CDP-shaped sources: passive or near-passive, effectively free. SSH banner grabs and single authentication attempts: one log line per attempt if `login on-failure log` is configured -- its absence is itself reportable -- so a modest credential-guessing test is affordable where logging exists and reckless where it does not. Web-management probing (the 20198 surface): fingerprint requests are cheap, but any exploit-class request against a production edge device is an event the vendor's own telemetry may catch, and it belongs late in the engagement and with the client informed. The loudest step in the whole IOS audit is not a probe at all -- it is the config pull on devices where the only access method is a shared account. The audit rule I hold my team to: name the log line each probe would produce if hardening worked, and skip any probe whose price the client has not agreed to pay.

## Failure modes: when the hardening breaks or the audit misreads it

Every door has a failure signature, and the wrong recovery causes outages. The access-class blocks your own management subnet: classic causes are wildcard-mask direction confusion (`0.0.0.255` means /24, but people write `255.255.255.0` and permit one address) and ACL ordering -- a `deny any` placed above the permit line silently locks everyone out. The right recovery is testing every access-class change with a `reload in 10` and a confirm, the oldest trick in IOS and still the one that saves the engagement. SNMPv3 deployed and the collector goes quiet: usually the `snmp-server group` priv level does not match what the collector requests (authNoPriv versus authPriv mismatch) -- the wrong recovery is re-adding a v2c community "temporarily," which is how v2c never leaves; the right one is checking the group's `read`/`notify` views and the engine ID sync. Type-6 encryption enabled and a config restore fails on a replacement device: the config key lives in NVRAM and was never escrowed -- the wrong recovery is disabling encryption to restore service, permanently; the right one is key escrow in the password vault from day one. CoPP drops OSPF/BGP neighbors after deployment: the control-plane class for routing protocols was never created, and the wrong recovery is exempting "everything" -- the right one is explicit classes for the routing protocols with their real rates, verified with `show policy-map control-plane` input/outpack drops. And the audit-side failure: `show ip sockets` looks clean but the device still answers on a port -- sockets view hides some listeners that `show control-plane host open-ports` catches, which is why the audit runs both and trusts neither alone. Every failure here is survivable with one rollback path planned in advance; every unplanned recovery I have watched turned a hardening win into an outage report.

## Verification, time, and the quiet half of the baseline

IOS configs drift -- every change window, every emergency fix, every contractor adds a line. The hardening that lasts is verified periodically with the attacker's questions: what is listening, who can log in from where, what secrets are in what format, what services are announcing themselves. Run it as a scripted sweep across the fleet (`show run | section line vty`, `show ip sockets`) and diff quarter over quarter, treating new answers as findings. Logging and time are the quiet half, usually skipped because they do not look like controls: NTP with authentication, `service timestamps log datetime msec localtime`, and `logging host <collector>` give every other control its evidentiary value -- an ACL that blocked a scan, a VTY login at 3 a.m., a config change outside the change window (`show archive log config all` records configuration sessions when `archive` and `log config` are enabled, and `login on-failure log` covers the authentication trail). Without synchronized time and centralized logs, the device's own memory is both the only record and the first thing an attacker with enable privileges would alter.

| Surface | Command-level check | Failure I actually find | What it costs |
|---|---|---|---|
| VTY sources | `show run \| section line vty` + access-class | no ACL, whole routed interior | lateral movement into control plane |
| secret storage | grep configs for `secret 5` / `password 7` | type 7 on legacy user lines | instant credential recovery from any leak |
| default services | `show ip sockets` | CDP, v2c `public`-family, http server | version + topology disclosure |
| control plane | `show policy-map control-plane` | CoPP absent on edge devices | RP starvation; no rate limit on mgmt floods |
| integrity | archive log config, image hash verify | no config archive, no diff | implant persistence undetectable |

The lesson from that aggregation ring generalizes: hardening a router is not making it hard to attack. It is making the number of ways to reach its brain small enough that you can name every one -- and then instrumenting each of them, because the ones you cannot name are the ones CVE-2023-20198-shaped days are made of.

## The dialectic: the strongest defense, stated honestly

The strongest IOS/IOS-XE posture I have audited: no passwords at all -- every secret is a type 8 or type 9 hash, `no ip http server` and `no ip http secure-server` unless the device genuinely serves a web UI, CoPP policing management-plane classes, AAA with TACACS+ command authorization. Stated that way, the forty-routers-one-type-5-hash story cannot happen.

The bypass evolution, each rung real. Type 9 scrypt dies to the shared secret: a strong hash of a weak passphrase distributed in a template, and 2^30 offline guesses is a coffee break. Management VRF dies to the interface never moved: the in-band management SVI forgotten, the device answers on both. ACL-restricted vty dies to the ACL's source semantics: one `permit ip any any` added during a change window -- I have found that exact line more than once. SSH hardening dies to the legacy peer: one NMS server needing an old KEX widened the cipher list globally. CoPP dies to its own success: too-narrow classification drops legitimate traffic during events, so operations raise rates until the protection is nominal. The defense genuinely holds on device-local secrets and service state -- enumerable, testable. It frays on network-wide consistency: ACLs, VRF assignment, CoPP tuning, because consistency across forty devices is operational, not configuration.

## End-to-end trace: one SSH session, from probe to config

Follow one artifact: a management SSH session against a hardened router.

1. Reachability. The attacker's scan finds TCP 22 open on the in-band SVI -- the interface the VRF hardening missed.
2. Negotiation. The client offers a modern suite; the router's algorithm list accepts it.
3. Authentication. The attacker uses the template credential -- passphrase recovered offline from the config backup in the NMS share.
4. Authorization. AAA command authorization is configured; the recovered account is level 15, authorized by a TACACS+ profile never narrowed.
5. Configuration. `show run` is one authorized command; the exfil is terminal output, indistinguishable from an operator's session.
6. Persistence. The attacker adds one vty line permitting a new source subnet.

The audit lesson: every hop but 2 was decided by a policy document rather than a control. The device did exactly what the configuration said, and the configuration was distributed by template with no verification that its assumptions still held.

## Actor tiers: the same router, three opponents

Script kiddie: runs the public Cisco scanner against the internet-reachable management port, tries default and leaked community strings, and probes for CVE-2023-20198-class issues with the PoC of the month. Defenders see connection attempts to 22 and 443 from hosting ranges. Organized intrusion set: enters through the NMS layer first -- the config backup share, the TACACS+ server, the jump host. Device-facing activity is minimal: one session, config read, one-line change. Defenders see a legitimate-looking SSH session from the management subnet -- the source is trusted by design, which is the entire problem. Advanced actor: targets the routing protocol, not the management plane: a modified prefix-list shifting traffic through an observer, pushed by a compromised NMS. Nothing in device logs looks like an attack. Detection means treating the NMS as Tier-0 and diffing configs against the golden template continuously.

## Detection engineering artifact: config-diff alerting as the rule

Device-generated logs cannot catch the quiet session, so the detection must live in configuration state. The Syslog-and-diff pattern I deploy:

```
event manager applet CONFIG-ALERT
 event syslog pattern "%SYS-5-CONFIG_I"
 action 1.0 info type snmp-varbind oid 1.3.6.1.4.1.9.9.43.1.1.6.1.3
 action 2.0 mail to "netsec-alerts@corp.example" \
   from "rtr-gw01@corp.example" \
   subject "CONFIG CHANGE on hostname" body "$_cli_result"
```

Paired with its server-side twin: a scheduled job that pulls `show archive config differences nvram:startup-config system:running-config` nightly and diffs against the golden template. False-positive budget: legitimate change windows produce the bulk of config events -- two to six authorized changes per week on a forty-device estate, each with a ticket. The EEM mail alert is the cheap half; the nightly diff is the control, and its false-positive rate is exactly the organization's unauthorized-change rate -- the number the report cares about. Deployment precondition: `archive` with `log config` enabled -- without it, neither half has anything to compare.

## What I would hunt next

Three surfaces this topic implies. Template drift: I would diff every device's config against the golden template and rank deltas by security relevance, because the delta list is the estate's true posture and the template is fiction after month three.

## Proof of concept

`v5-poc/cisco-ios-hardening-poc.py` audits an IOS running-config offline -- embedded fixture or a file argument -- and produces exactly the named-doors ledger this README describes, plus the secret-format and service-surface findings:

```
[1] named-doors ledger (target <= 3 per device)
    vty 0 4 (telnet+ssh)         OPEN
    snmp v2c 'public' (RO)       OPEN
    http server                  OPEN
[2] service/secret findings
    FINDING type 7 'password' -- reversible encoding, not a hash
SUMMARY: 6 doors named (target 3), 3 weak-secret lines, 11 service findings
```

Expected output (against the embedded vulnerable fixture): every VTY set without an access-class, telnet transport, each v2c community, the http listener, and each type 5/7 secret is a named finding. Run against the lab's `golden.cfg`, the same script reports 3 doors and zero findings -- the audit target in one line.

## The lab

`v5-lab/cisco-ios-hardening-lab.yml` runs the README's scripted fleet sweep locally with no devices: a fixture fleet (`golden.cfg`, `drifted.cfg`, `vulnerable.cfg`) is audited door by door, then diffed golden-vs-drifted to reproduce the template-drift hunt. `docker compose -f v5-lab/cisco-ios-hardening-lab.yml up` prints one ledger block per device; the drift diff at the end is the estate's true posture. Teardown is `docker compose down`; nothing in the lab touches a network.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
