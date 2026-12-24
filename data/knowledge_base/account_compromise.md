# Account compromise playbook

## What it is
A successful login shortly after many failed logins from the same source suggests an attacker may have guessed valid credentials.

## Investigation steps
1. Identify the account and the source IP of the successful login.
2. Check what the account did after the login: new sessions, privilege changes, new accounts, file access.
3. Ask the account owner whether they logged in from that location and time.
4. Check the same IP against other accounts and other hosts.

## False positives
The real user typing a wrong password many times before succeeding, or an approved automation job.

## Containment (requires human approval)
Consider forcing a password reset, revoking active sessions, disabling the account temporarily, and escalating to Tier 2.
