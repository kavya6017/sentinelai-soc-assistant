# Brute-force login playbook

## What it is
Many failed logins from one source IP in a short time, usually automated password guessing against SSH or web logins.

## Investigation steps
1. Confirm the failed-login count, targeted usernames and time span from the evidence.
2. Check whether the source IP belongs to an approved scanner or a known admin host.
3. Look for any successful login from the same IP after the failures.
4. Check whether the targeted accounts exist and whether they are privileged.

## False positives
Approved vulnerability scanners, automation using an old password, a user who forgot a password.

## Containment (requires human approval)
Consider blocking the source IP at the firewall, enabling rate limiting or account lockout, and requiring MFA for the targeted accounts.
