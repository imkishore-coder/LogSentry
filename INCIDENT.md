\# LogSentry – Security Incident Report



\## Incident Summary



\*\*Incident Type:\*\* Suspected Brute-force Login Attempt  

\*\*Severity:\*\* High  

\*\*Source:\*\* Linux SSH Authentication Logs  

\*\*Suspicious IP:\*\* 192.168.1.50  

\*\*Targeted Account:\*\* admin  

\*\*Detection Rule:\*\* 5 or more failed login attempts within 2 minutes



LogSentry analyzed the Linux authentication logs and detected repeated failed SSH login attempts originating from IP address 192.168.1.50.



Five failed login attempts targeting the admin account occurred within the configured two-minute detection window. The activity triggered a brute-force security alert.



\## Incident Timeline



| Time | Event |

|---|---|

| 09:02:00 | Failed login attempt for invalid user hacker from 192.168.1.50 |

| 09:04:00 | Failed login attempt for admin |

| 09:04:20 | Second failed login attempt for admin |

| 09:04:40 | Third failed login attempt for admin |

| 09:05:00 | Fourth failed login attempt for admin |

| 09:05:20 | Fifth failed login attempt; brute-force alert triggered |



All five admin login failures originated from 192.168.1.50.



\## Detection Results



\- Total authentication events analyzed: 12

\- Successful logins: 4

\- Failed logins: 8

\- Security alerts generated: 1

\- Failed attempts within detection window: 5

\- Targeted username: admin



\## Security Recommendations



1\. \*\*Block or restrict the suspicious IP:\*\* Investigate 192.168.1.50 and consider blocking it through appropriate firewall rules if unauthorized activity is confirmed.



2\. \*\*Enable multi-factor authentication:\*\* Require MFA for SSH and other sensitive account access wherever supported.



3\. \*\*Implement account protection:\*\* Use strong passwords, disable unnecessary accounts and consider rate limiting or account lockout policies.



4\. \*\*Monitor authentication activity:\*\* Continuously analyze login logs and investigate repeated failures.



\## Conclusion



LogSentry successfully identified suspicious SSH authentication activity using its configurable brute-force detection rule.



The detection demonstrates how automated log analysis can help security administrators identify potential unauthorized access attempts.



\*\*Note:\*\* This report is based on simulated authentication logs created for educational and testing purposes. The activity does not establish that a real attack occurred.



