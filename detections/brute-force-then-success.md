The detection returned only this IP, with no false positives from the normal activity in the dataset.

Alert Configuration
Name: Brute force attack followed by success
Type: Scheduled (daily)
Time range: Last 24 hours
Trigger condition: Number of results > 0
Action: Add to Triggered Alerts
Throttle: Suppress by src_ip for 24 hours to avoid repeat alerts
Limitations
Data is synthetic. No real attack was run, so this validates the logic only.
The search does not check event order, so a success before the failures would also match. A production version should confirm the success came after the failures, within a short window (for example 10 minutes).
The threshold is static and would need tuning against real baseline traffic.
Fields are simple key=value pairs, not real Windows (4625/4624) or Linux auth.log data.
Response Recommendations
Check whether the successful login came from the same IP as the failures.
Review activity by that account after the login (new processes, file access, privilege changes).
Reset the account password and terminate active sessions.
Block or rate-limit the source IP.
Enforce MFA and account lockout policies.
Next Steps
Run a real attack (Hydra against SSH on the lab VM) and forward auth.log to Splunk.
Rewrite the detection for Windows Event IDs 4625 and 4624.
Add time-ordering with streamstats or transaction.
Map detection coverage in an ATT&CK matrix.
