# SecureScan viva questions and answers

Understand each answer and say it in your own words. Open the named file and be
ready to explain it.

## Project basics

**1. What is SecureScan?**
A defensive tool that assesses authorized lab systems: ports, web security
settings and CVE candidates, with history and PDF reports.

**2. Is it a penetration testing or exploitation tool?**
No. It does not exploit flaws, guess passwords or hide its scans.

**3. Vulnerability assessment versus penetration testing?**
Assessment identifies and reports possible weaknesses. Penetration testing also
attempts, with permission, to show that they can be exploited.

**4. What is new or useful in your project?**
It does not claim to beat mature scanners. Its value is one workflow with
enforced lab limits and results that state their uncertainty.

## Networking

**5. What is a port?**
A number that lets one host direct network traffic to a particular service.

**6. How does your TCP scan work?**
It attempts a normal TCP connection. Success means open, refusal means closed,
no reply in time is reported as filtered, and other failures as errors.

**7. What is the TCP three-way handshake?**
SYN, SYN-ACK, ACK. A connect scan completes it.

**8. Why not a SYN (half-open) scan?**
It needs raw-packet privileges, and the brief ruled out stealth scanning. A
connect scan is ordinary and can be logged by the target.

**9. Why threads?**
Most time is spent waiting on the network, so several waits can overlap. The
number of workers is limited in config.py.

**10. How are services identified?**
By the port number (a guess), a banner the service sends, or Nmap's probes.
None proves the version.

**11. Why use subprocess for Nmap, and how is it safe?**
It avoids an extra library. The arguments are a fixed list, no shell is used, the
target is validated, and there is a time limit.

## Input safety

**12. How do you block public targets?**
The default Local Lab Mode accepts only IPv4 loopback, the three private ranges
and listed lab names. A public target needs an entry in the .env scope, Authorized
Network or Public Web Mode, and a confirmation for that scan. Link-local, reserved
and IPv6 addresses are blocked in every mode. This limits scope; it cannot prove
ownership.

**13. What is DNS rebinding, and how do you handle it?**
A name resolves to a safe address during the check and another one later. The
scanner checks every answer, connects to an address it checked, and does not
resolve the name again.

**14. Why reject 127.1 or 2130706433?**
Some systems read them as IP addresses. Rejecting ambiguous forms keeps the check
predictable.

**15. Does a private IP mean you may scan it?**
No. Permission comes from the owner. College Wi-Fi also uses private addresses.

**16. How do you prevent SQL injection?**
Values are passed as query parameters, separately from the SQL text.

**17. Why escape text from a target?**
It is untrusted. It could affect the interface, a spreadsheet or PDF markup.

## Web security

**18. What does Content-Security-Policy do?**
It tells the browser which sources a page may load from, which can reduce the
effect of cross-site scripting. It does not fix the underlying flaw.

**19. What is HSTS?**
A header telling browsers to use HTTPS for a site. Browsers ignore it over HTTP.

**20. Secure, HttpOnly and SameSite?**
Secure: send only over HTTPS. HttpOnly: page scripts cannot read it. SameSite:
limits sending with cross-site requests.

**21. What is clickjacking?**
A page is framed invisibly so the user clicks something unintended. CSP
frame-ancestors or X-Frame-Options helps prevent it.

**22. How do you check certificates?**
First a normal verified handshake. If verification fails, a second unverified
handshake reads the certificate so its dates can be reported. No secrets are sent.

**23. Does HTTPS mean a website is secure?**
No. It protects data in transit. The application can still have flaws.

## CVE and risk

**24. CVE, CPE and CVSS?**
CVE identifies a vulnerability, CPE names a product and version, and CVSS rates
severity.

**25. Why is a version match not confirmation?**
The version may be wrong, a distribution may have backported a fix, or the flaw
may need a particular configuration.

**26. State your severity bands.**
Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9. Informational when
there is no score above 0.

**27. What does a missing CVSS score mean?**
Unknown. It does not mean low risk.

**28. Explain your triage score.**
CVSS x 10 x weight: 1.0 confirmed manually, 0.6 Medium, 0.3 Low; Not affected is
0. Example: 10.0 at Medium gives 60. The weights are our design choice and are
not validated. It only orders review work.

**29. What is CISA KEV?**
A catalog of vulnerabilities known to have been exploited. Listing does not show
that your system is affected.

**30. Is a web finding's priority a CVSS score?**
No. It is SecureScan's own rating for configuration observations.

**31. How do you respect NVD limits?**
Requests are spaced (longer without an API key), recent responses are cached, and
errors are reported without automatic retries.

## Design, testing and limits

**32. Why Streamlit and SQLite?**
Streamlit builds a data dashboard in Python. SQLite needs no separate server and
suits one local user. Neither choice by itself makes a multi-user product.

**33. Explain your database.**
Four tables: scans, ports, findings and cve_matches. Child rows are deleted with
their scan.

**34. How did you test it?**
Automated tests with temporary databases and localhost servers, simulated NVD and
Nmap data, plus separate live and manual checks.

**35. Do 196 passing tests mean there are no bugs?**
No. Earlier tests passed while unusual input could still stop PDF creation.
Hostile-input testing found it, and a regression test now covers it.

**36. What is a false positive and a false negative?**
Reporting a problem that is not real; missing one that is.

**37. What are the main limitations?**
TCP only, one host, no crawling or exploitation, simple version comparison,
possibly incomplete NVD data, no user accounts or encryption.

**38. What would you improve next?**
Distribution advisories, scan comparison, measured test coverage, Windows testing.

**39. Did you use AI assistance?**
Answer truthfully and follow your college's rules. This project's code and
documents were produced with help from Claude. Explain what you ran, checked and
understand yourself, and do not claim work you did not do.
