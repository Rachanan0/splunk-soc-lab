# Detection Validation: SSH Brute Force (Real Attack)

## Summary
The brute-force detection built against synthetic data was validated against a
real attack. A Kali Linux VM was used to run Hydra against SSH on the Splunk
host, and the resulting real `sshd` logs were ingested into Splunk and matched
by the detection.

## Environment
- **Attacker:** Kali Linux VM (192.168.56.102), VirtualBox host-only network
- **Target:** Ubuntu VM running Splunk and OpenSSH server (192.168.56.10)
- **Log source:** `/var/log/auth.log`, monitored into Splunk index `linux-auth`,
  sourcetype `linux_secure`

## MITRE ATT&CK Mapping
- **Tactic:** Credential Access
- **Technique:** T1110 Brute Force

## Attack Command

```bash
hydra -l rachana -P ~/passwords.txt ssh://192.168.56.10
```

A 5-entry wordlist was used, with the correct password placed last, so the
attack produces several failures before a successful login.

## Detection Query (real data)

```
index=linux-auth "Failed password" OR "Accepted password"
| rex "(?<result>Failed|Accepted) password for (?<ssh_user>\S+) from (?<src_ip>\S+)"
| stats count(eval(result="Failed")) as failures, count(eval(result="Accepted")) as successes by src_ip
| where failures >= 3 AND successes >= 1
```

Unlike the synthetic version, this query uses `rex` to extract `result`,
`ssh_user`, and `src_ip` from raw `sshd` log lines, since real syslog output
is plain text rather than key=value pairs.

## Result

| src_ip | failures | successes |
|---|---|---|
| 192.168.56.102 | 4 | 1 |

The detection correctly identified the attacking host (the Kali VM) with no
false positives from other log activity (cron, sudo, systemd-logind) present
in the same file.

## Alert
- **Name:** SSH Brute Force - Real Attack (Live Lab)
- **Trigger condition:** Number of results > 0
- **Action:** Add to Triggered Alerts

## Why This Matters
This closes the loop from the earlier synthetic-data detection: the same
logic was proven against a real exploitation attempt, end to end —
**attack → raw log → parsed fields → detection → alert.**

## Limitations
- Lab-only attack against a host the analyst owns and controls.
- Single attacker IP and a short wordlist; a production detection should also
  consider distributed brute force (many IPs, low volume each) and failed
  logins without a following success.
- No time-window check between the failures and the success; a stricter
  version would confirm the success occurred shortly after the failures.
