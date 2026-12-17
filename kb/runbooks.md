# SOC runbooks

## RB-01 Brute Force Against a Host

### Confirm the pattern

Count failures per source and per account over the last hour. Confirm the failures are a burst and not a user repeatedly mistyping a password. Check whether any logon succeeded after the failures — that single fact changes the severity more than the failure count does.

### Contain

Block the source at the edge if the burst is still running. If a successful logon followed the failures, treat the account as compromised, not as targeted: reset the credential, revoke sessions, and review what the account touched.

### Verify and close

Check for new persistence created after the success, and for lateral logons from the host. Record the source, the account set, the failure count, and the first and last timestamps. Close as benign only when the failures came from an internal host with a matching success seconds later.

## RB-02 Malware Detected on an Endpoint

### Isolate first, analyse second

Remove the host from the network at the switch or the firewall. Do not reboot and do not clean in place until volatile data is captured: running processes, network connections, scheduled tasks, and recent files in temp and public directories.

### Identify scope

Hash the payload and check whether the same hash appears on other hosts. Look for the parent process that dropped it, the download source, and any credential access attempted after execution. A single quarantined file with no execution is a different incident from a file that ran.

### Eradicate and restore

Remove the payload and every persistence item found, then reimage rather than clean when the payload had administrative context. Rotate any credential that was present on the host. Restore data from a backup that predates the execution.

### Follow up

Watch the host for seven days. Update the detection that fired, or write one if nothing fired.

## RB-03 Suspicious Outbound Connection

### Characterise the channel

Pull flow records for the destination: connection interval, byte counts, jitter, and first-seen date. Regular intervals with low jitter and small uploads are beaconing. Large uploads after a quiet period are exfiltration.

### Identify the process

On the host, map the destination to the owning process and its parent. Check whether the process was installed recently, whether it is signed, and whether it survives reboot.

### Contain without tipping off

Block the destination at egress and, where the tooling allows, keep the host running to observe whether the payload retries or switches destination. A blocked beacon that immediately changes domain is a stronger finding than a silenced host.

### Decide

If the channel carried credentials or file content, escalate to a full incident and start the containment runbook. If the destination is a sanctioned service and the process is expected, document it and tune the rule.
