# Splunk SOC Lab

Home SOC lab built on Splunk Enterprise (Ubuntu VM, VirtualBox).

## Detections
| Detection | MITRE ATT&CK | Status |
|---|---|---|
| Brute force followed by success | T1110 | Done (synthetic data) |

## Roadmap
- [ ] Real attack with Hydra, forward auth.log
- [ ] Windows endpoint with Sysmon + Universal Forwarder
- [ ] Wazuh, SOAR, UEBA, BAS phases

## Lessons learned
Disk sizing, dpkg locks, running Splunk as non-root, duplicate data ingestion.
