# Incident narrative: user22 / S00383

At 2026-11-24 23:47:00, user22 logged in from 185.190.17.7 on NEW-8983. The session opened 15 files (12 sensitive) and downloaded 498.0 MB. Risk score: 100/100. The pattern is consistent with account misuse, but is not proof.

## Supporting evidence
- Device is not in the asset register
- Login from an external IP
- Login outside 07:00-20:59
- MFA not completed
- 3 failed attempts before success
- 12 sensitive files accessed
- 498.0 MB downloaded

## Conflicting evidence
- A replaced laptop, travel or approved work could explain some signals

## Recommendations
- P1: Confirm with the user by phone and preserve all three logs
- P1: Suspend the session and reset password and tokens
- P2: Alert on or block bulk downloads of sensitive files
- P2: Enforce MFA for new devices and external IPs
- P2: Lock or delay accounts after repeated failed logins
- P3: Keep the asset register current
