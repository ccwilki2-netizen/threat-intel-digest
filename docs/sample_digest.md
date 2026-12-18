# Threat intel digest: Lakeshore Credit Union

Window: 2026-12-01 to 2026-12-17 (UTC dates). Items: CISA KEV 43, advisory feeds 40, NIST NVD 52; 133 stories.

Sections: Act now 26, Watch 5, FYI 36. Left out (not on the watchlist and not known to be exploited): 66.

## Act now

- **Ping Identity PingIDM Incorrect Permission Assignment for Critical Resource Vulnerability**: Identity should treat this as urgent because an authenticated user can run arbitrary scripts on the PingIDM server, the flaw is exploited and in CISA KEV, and upgraded installs need a configuration update. CVE ids: CVE-2026-80325. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-80325
- **Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerability**: Identity should check whether self-service registration is exposed in the top-level realm, because this exploited KEV flaw can give an attacker temporary elevated access, including in some PingIDM or ForgeOps deployments. CVE ids: CVE-2026-133146. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-133146
- **Microsoft security advisory – December 2026 monthly rollup (AV26-1243) – Update 2**: Messaging should apply the December rollup to Exchange and related Microsoft products, since two of its CVEs are exploited and in CISA KEV. CVE ids: CVE-2026-142748, CVE-2026-145705. Sources: https://cyber.gc.ca/en/alerts-advisories/microsoft-security-advisory-december-2026-monthly-rollup-av26-1243
- **F5 BIG-IP Incorrect Use of Privileged APIs Vulnerability**: Network Engineering should patch BIG-IP and review who holds the Manager role, because this exploited KEV flaw lets those accounts run arbitrary commands through iControl REST. CVE ids: CVE-2026-41225. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-41225
- **F5 security advisory (AV26-461) - Update 1**: Network Engineering should confirm the May 2026 F5 fixes are on BIG-IP, now that CISA has added CVE-2026-41225 to KEV. CVE ids: CVE-2026-41225. Sources: https://cyber.gc.ca/en/alerts-advisories/f5-security-advisory-av26-461
- **Broadcom VMware vCenter Server Improper Authentication Vulnerability**: Infrastructure should patch vCenter now, because unauthenticated attackers are exploiting vmdir to create administrator accounts and reach SSO data. CVE ids: CVE-2026-123903. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-123903
- **Palo Alto PAN-OS Improper Verification of Cryptographic Signature Vulnerability**: Network Engineering should patch PAN-OS firewalls that use SAML authentication, because this exploited KEV flaw allows denial of service or unauthorized requests to internal services. CVE ids: CVE-2026-0342. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-0342
- **Palo Alto Networks security advisory (AV26-1253) – Update 1**: Network Engineering should check PAN-OS 10.2–12.2 and Prisma Access against this advisory, which covers the exploited SAML flaw and an authenticated RCE. CVE ids: CVE-2026-0342, CVE-2026-0343. Sources: https://cyber.gc.ca/en/alerts-advisories/palo-alto-networks-security-advisory-av26-1253
- **2026-025: Critical Vulnerability in F5 BIG-IP Access Policy Manager**: Network Engineering should apply F5's engineering hotfix to any BIG-IP APM with a VDI profile, since unauthenticated RCE is being exploited in the wild. CVE ids: none. Sources: https://cert.europa.eu/publications/security-advisories/2026-025/
- **F5 BIG-IP APM Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') Vulnerability**: Network Engineering should fix BIG-IP APM systems with VDI profiles first, because unauthenticated attackers can run code in TMM and the flaw is in KEV. CVE ids: CVE-2026-145717. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-145717
- **Microsoft Exchange Server Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) Vulnerability**: Messaging should deploy Microsoft's mitigations for Outlook on the web now, because a crafted email can read or send mail as the user, the flaw is exploited, and the permanent update is still pending. CVE ids: CVE-2026-145693. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-145693
- **Ping Identity PingIDM Improper Preservation of Permissions Vulnerability**: Identity should patch PingIDM, because lower-privileged users can get around field-level access controls and gain elevated privileges, and the flaw is exploited and in KEV. CVE ids: CVE-2026-80326. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-80326
- **Barracuda Email Security Gateway OS Command Injection Vulnerability**: Messaging should upgrade the Email Security Gateway to 9.4.0.033 or later or apply vendor mitigations, because unauthenticated attackers can run commands, possibly as root (CVSS 9.8, in KEV). CVE ids: CVE-2026-151754. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-151754
- **Barracuda security advisory (AV26-1275) – Update 1**: Messaging should treat this as confirmation that the Barracuda ESG command injection is exploited and was added to KEV on December 17, 2026. CVE ids: CVE-2026-151754. Sources: https://cyber.gc.ca/en/alerts-advisories/barracuda-security-advisory-av26-1275
- **Apache Tomcat Improper Input Validation Vulnerability**: Digital Banking should confirm its Tomcat servers behind reverse proxies are patched, because this exploited KEV flaw can enable HTTP request smuggling. CVE ids: CVE-2023-45648. Sources: https://nvd.nist.gov/vuln/detail/CVE-2023-45648
- **Fortinet FortiWeb Path Traversal Vulnerability**: Network Engineering should patch FortiWeb, because unauthenticated attackers can bypass authentication and act as an administrator, and the flaw is exploited and in KEV. CVE ids: CVE-2026-142383. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-142383
- **Microsoft Windows Out-of-bounds Read Vulnerability**: Endpoint Engineering should patch Windows HTTP.sys, because unauthenticated attackers can leak memory with crafted HTTP requests and the flaw is in KEV. CVE ids: CVE-2026-145705. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-145705
- **Fortinet security advisory (AV26-1256) – Update 2**: Network Engineering should review this multi-product Fortinet advisory, which includes the FortiWeb flaw and an exploited FortiAnalyzer/FortiManager CVE, both now in KEV. CVE ids: CVE-2026-147577, CVE-2026-142383. Sources: https://cyber.gc.ca/en/alerts-advisories/fortinet-security-advisory-av26-1256
- **AL26-031 - Vulnerability impacting Microsoft Internet Information Services (IIS) - CVE-2026-105519**: Endpoint Engineering should apply Microsoft's December 10 out-of-band IIS update, especially where ASP.NET Forms authentication is used, because the flaw is exploited. CVE ids: CVE-2026-105519. Sources: https://cyber.gc.ca/en/alerts-advisories/al26-031-vulnerability-impacting-microsoft-internet-information-services-iis-cve-2026-105519
- **Microsoft security advisory (AV26-1260) – Update 1**: Endpoint Engineering should patch IIS on Windows 10, Windows 11 and Windows Server 2016–2025, because this RCE is exploited and was added to KEV on December 10, 2026. CVE ids: CVE-2026-105519. Sources: https://cyber.gc.ca/en/alerts-advisories/microsoft-security-advisory-av26-1260
- **Microsoft Windows Improper Resolution of Path Equivalence Vulnerability**: Endpoint Engineering should deploy the out-of-band IIS update, because this KEV flaw allows unauthenticated RCE on apps that use ASP.NET Forms authentication with configuration-based access restrictions. CVE ids: CVE-2026-105519. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-105519
- **2026-024: Critical Vulnerabilities in Microsoft IIS, .NET Framework and HTTP.sys**: Endpoint Engineering should patch IIS, .NET and HTTP.sys together, because exploitation is reported for the ASP.NET RCE and the IIS flaw. CVE ids: CVE-2026-142748, CVE-2026-145705, CVE-2026-105519. Sources: https://cert.europa.eu/publications/security-advisories/2026-024/
- **JetBrains TeamCity Authorization Bypass Through User-Controlled Key Vulnerability**: Application Development should patch TeamCity On-Premises, because unauthenticated attackers can impersonate build agents, steal build secrets and tamper with artifacts, and the flaw is in KEV. CVE ids: CVE-2026-136858. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-136858
- **JetBrains security advisory (AV26-1224) – Update 2**: Application Development should upgrade TeamCity to 2026.3, 2026.2.3 or 2026.1.7, because this flaw is exploited and was added to KEV on December 10, 2026. CVE ids: CVE-2026-136858. Sources: https://cyber.gc.ca/en/alerts-advisories/jetbrains-security-advisory-av26-1224
- **Microsoft .NET Framework Code Injection Vulnerability**: Application Development should patch .NET Framework on hosts running ASP.NET apps, because unauthenticated attackers can execute code with crafted request paths and the flaw is in KEV. CVE ids: CVE-2026-142748. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-142748
- **Grafana Cross-Site Scripting and Open Redirect Vulnerability**: Infrastructure should patch Grafana, because this exploited KEV flaw allows script execution in users' browsers and SSRF if the Image Renderer plugin is installed. CVE ids: CVE-2025-4123. Sources: https://nvd.nist.gov/vuln/detail/CVE-2025-4123

## Watch

- **CVE-2026-127506: Vulnerability in the Oracle Text component of Oracle Database Server**: Data Platform should plan to patch Oracle Database, because a low-privileged user with Create Session can take over Oracle Text (CVSS 9.9), though no exploitation is stated. CVE ids: CVE-2026-127506. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-127506
- **CVE-2026-18160: IBM Financial Transaction Manager (FTM) 4.0.6.0 through 4.0.6.0 iFix6, 4.0.7.0, 4.0.8.0, 4...**: Payments should check FTM versions 4.0.6.0–4.0.11.1, because missing authentication could allow remote code execution (CVSS 9.6), though no exploitation is stated. CVE ids: CVE-2026-18160. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-18160
- **Oracle Corporation security advisory (AV26-1270)**: Data Platform should schedule the December 2026 Oracle Critical Patch Update, which includes fixes for Oracle Database Server. CVE ids: none. Sources: https://cyber.gc.ca/en/alerts-advisories/oracle-corporation-security-advisory-av26-1270
- **2026-027: Critical Vulnerabilities in Citrix NetScaler Products**: Network Engineering should plan NetScaler ADC/Gateway updates for 4 critical flaws, which include authentication bypass and possible RCE, though no exploitation was reported at the time of writing. CVE ids: none. Sources: https://cert.europa.eu/publications/security-advisories/2026-027/
- **CVE-2026-125148: Authentication bypass by spoofing in Microsoft Purview allows an unauthorized attacker to ...**: Compliance should follow Microsoft's guidance for Purview, because a network attacker could elevate privileges through this flaw (CVSS 9.8), though no exploitation is stated. CVE ids: CVE-2026-125148. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-125148

## FYI

- **CVE-2022-51036: Landray OA contains an unauthenticated remote code execution vulnerability in the /data/sy...**: Landray OA is not on the watchlist; this unauthenticated RCE is exploited. CVE ids: CVE-2022-51036. Sources: https://nvd.nist.gov/vuln/detail/CVE-2022-51036
- **Drupal Core Missing Authorization Vulnerability**: Drupal is not on the watchlist; this JSON:API information disclosure is exploited and in KEV. CVE ids: CVE-2026-154269. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-154269
- **Acronis security advisory (AV26-1281)**: The Acronis cPanel/WHM backup plugin is not on the watchlist; these local privilege escalation flaws are exploited. CVE ids: CVE-2026-152070, CVE-2026-152079. Sources: https://cyber.gc.ca/en/alerts-advisories/acronis-security-advisory-av26-1281
- **Drupal security advisory (AV26-1276) – Update 1**: Drupal is not on the watchlist; this critical information disclosure is exploited and in KEV. CVE ids: CVE-2026-154269. Sources: https://cyber.gc.ca/en/alerts-advisories/drupal-security-advisory-av26-1276
- **Veeam security advisory (AV26-777) – Update 2**: Veeam ONE and Service Provider Console are not on the watchlist; both CVEs are exploited and in KEV. CVE ids: CVE-2026-58072, CVE-2026-58073. Sources: https://cyber.gc.ca/en/alerts-advisories/veeam-security-advisory-av26-777
- **2026-028: Critical Vulnerability in Cisco ASA and FTD**: Cisco ASA/FTD is not on the watchlist; this unauthenticated RCE against the VPN web server is exploited. CVE ids: none. Sources: https://cert.europa.eu/publications/security-advisories/2026-028/
- **Zyxel Multiple Firewalls Improper Authentication Vulnerability**: Zyxel firewalls are not on the watchlist; this exploited KEV flaw gives unauthenticated admin access. CVE ids: CVE-2022-0342. Sources: https://nvd.nist.gov/vuln/detail/CVE-2022-0342
- **Apple Multiple Products Out-of-Bounds Write Vulnerability**: Apple devices are not on the watchlist; this kernel code execution flaw is in KEV. CVE ids: CVE-2022-26771. Sources: https://nvd.nist.gov/vuln/detail/CVE-2022-26771
- **Apple Multiple Products Out-of-Bounds Write Vulnerability**: Apple devices are not on the watchlist; this GPU driver kernel memory disclosure is in KEV. CVE ids: CVE-2022-32793. Sources: https://nvd.nist.gov/vuln/detail/CVE-2022-32793
- **Liferay Portal and DXP Open Redirect Vulnerability**: Liferay is not on the watchlist; this open redirect is in KEV. CVE ids: CVE-2024-25608. Sources: https://nvd.nist.gov/vuln/detail/CVE-2024-25608
- **Google Chromium Out-of-Bounds Write Vulnerability**: Chromium is not on the watchlist; this sandbox escape is in KEV and affects Chromium-based browsers. CVE ids: CVE-2024-3157. Sources: https://nvd.nist.gov/vuln/detail/CVE-2024-3157
- **Argo Project Argo CD Improper Authentication Vulnerability**: Argo CD is not on the watchlist; this settings exposure flaw is in KEV. CVE ids: CVE-2024-37152. Sources: https://nvd.nist.gov/vuln/detail/CVE-2024-37152
- **Apache HTTP Server Improper Encoding or Escaping of Output Vulnerability**: Apache HTTP Server is not on the watchlist; this mod_rewrite flaw is in KEV and depends on configuration. CVE ids: CVE-2024-38474. Sources: https://nvd.nist.gov/vuln/detail/CVE-2024-38474
- **Vercel Next.js Improper Authorization Vulnerability**: Next.js is not on the watchlist; this middleware authorization bypass is in KEV. CVE ids: CVE-2025-29927. Sources: https://nvd.nist.gov/vuln/detail/CVE-2025-29927
- **Liferay Portal and DXP Cross-Site Scripting Vulnerability**: Liferay is not on the watchlist; this Marketplace App Manager XSS is in KEV. CVE ids: CVE-2025-4388. Sources: https://nvd.nist.gov/vuln/detail/CVE-2025-4388
- **Liferay Portal and DXP Cross-Site Scripting Vulnerability**: Liferay is not on the watchlist; this blogs component XSS is in KEV. CVE ids: CVE-2025-4576. Sources: https://nvd.nist.gov/vuln/detail/CVE-2025-4576
- **ADOdb SQL Injection Vulnerability**: ADOdb is not on the watchlist; this PostgreSQL SQL injection is in KEV. CVE ids: CVE-2025-46337. Sources: https://nvd.nist.gov/vuln/detail/CVE-2025-46337
- **Adobe Experience Manager Server-Side Request Forgery Vulnerability**: Adobe Experience Manager is not on the watchlist; this SSRF is in KEV. CVE ids: CVE-2025-54249. Sources: https://nvd.nist.gov/vuln/detail/CVE-2025-54249
- **SAP NetWeaver AS ABAP and ABAP Platform Improper Verification of Cryptographic Signature Vulnerability**: SAP NetWeaver is not on the watchlist; this authentication bypass is in KEV. CVE ids: CVE-2026-120017. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-120017
- **Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software Heap-based Buffer Overflow Vulnerability**: Cisco ASA/FTD is not on the watchlist; this unauthenticated RCE is in KEV. CVE ids: CVE-2026-131524. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-131524
- **Veeam Service Provider Console Path Traversal Vulnerability**: Veeam is not on the watchlist; this file-write flaw that can lead to RCE is in KEV. CVE ids: CVE-2026-58072. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-58072
- **Veeam Service Provider Console Authentication Bypass Using an Alternate Path or Channel Vulnerability**: Veeam is not on the watchlist; this agent impersonation flaw is in KEV. CVE ids: CVE-2026-58073. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-58073
- **Claris FileMaker Server Authorization Bypass Through User-Controlled Key Vulnerability**: FileMaker Server is not on the watchlist; this authorization bypass is in KEV. CVE ids: CVE-2026-86934. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-86934
- **Cisco security advisory (AV26-1273) – Update 1**: Cisco ASA/FTD is not on the watchlist; this VPN web server RCE is exploited and in KEV. CVE ids: CVE-2026-131524. Sources: https://cyber.gc.ca/en/alerts-advisories/cisco-security-advisory-av26-1273
- **SAP security advisory – November 2026 monthly rollup (AV26-1137) – Update 1**: SAP is not on the watchlist; one CVE from this rollup was added to KEV. CVE ids: CVE-2026-120017. Sources: https://cyber.gc.ca/en/alerts-advisories/sap-security-advisory-november-2026-monthly-rollup-av26-1137
- **VMware security advisory (AV26-1203) – Update 2**: This story carries no watchlist match, but it covers the exploited vCenter flaw already in Act now for Infrastructure plus a second exploited vCenter CVE. CVE ids: CVE-2026-123903, CVE-2026-123910. Sources: https://cyber.gc.ca/en/alerts-advisories/vmware-security-advisory-av26-1203
- **ONLYOFFICE Workspace Insufficient Verification of Data Authenticity Vulnerability**: ONLYOFFICE is not on the watchlist; this unauthenticated command execution flaw is in KEV. CVE ids: CVE-2026-142119. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-142119
- **Vite Improper Encoding or Escaping of Output Vulnerability**: Vite is not on the watchlist; this code injection flaw is in KEV. CVE ids: CVE-2026-140097. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-140097
- **Fortinet FortiAnalyzer and FortiManager Improper Authentication Vulnerability**: FortiAnalyzer and FortiManager are not on the watchlist; this unauthenticated admin command flaw is in KEV. CVE ids: CVE-2026-147577. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-147577
- **2026-026: Critical Code Injection Vulnerability in Cisco Secure Email Gateway**: Cisco Secure Email Gateway is not on the watchlist; this root-level code injection via crafted email is exploited. CVE ids: none. Sources: https://cert.europa.eu/publications/security-advisories/2026-026/
- **Cisco Secure Email Gateway Improper Neutralization of Directives in Dynamically Evaluated Code Vulnerability**: Cisco Secure Email Gateway is not on the watchlist; this Anti-Spam engine flaw is in KEV. CVE ids: CVE-2026-131530. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-131530
- **F5 AI Guardrails and Red Team Server-Side Request Forgery Vulnerability**: F5 AI products are not on the watchlist; this SSRF needs a non-default setting and is in KEV. CVE ids: CVE-2026-144435. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-144435
- **Meta Platforms WhatsApp Improper Input Validation Vulnerability**: WhatsApp is not on the watchlist; this IP disclosure flaw is in KEV. CVE ids: CVE-2026-23871. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-23871
- **Linux Kernel BPF Reuseport Race Condition Vulnerability**: The Linux kernel is not a watchlist item; this local privilege escalation is in KEV. CVE ids: CVE-2026-52910. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-52910
- **Microsoft Azure API Management Incorrect Authorization Vulnerability**: Azure API Management is not on the watchlist; this unauthenticated admin-operations flaw is in KEV, and remediation includes rotating secrets. CVE ids: CVE-2026-139934. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-139934
- **Acronis Acronis Backup Incorrect Authorization Vulnerability**: Acronis Backup plugins are not on the watchlist; this information disclosure flaw is in KEV. CVE ids: CVE-2026-87887. Sources: https://nvd.nist.gov/vuln/detail/CVE-2026-87887

## Method

A model pulled products, CVE ids and exploitation status out of each advisory, with word-for-word quotes. Code kept only the facts whose quotes and CVE ids appear in the advisory text. Sections were decided by code: Act now = on the watchlist and known to be exploited (stated in the text, or listed in CISA KEV); Watch = on the watchlist, not known to be exploited; FYI = known to be exploited, not on the watchlist. Inside a section: higher watchlist criticality first, then higher CVSS, then newer.

Draft for analyst review: not final until approved.

## Review notes (open issues)

- [data_note] The six KEV-sourced stories do not explicitly state exploitation in their text, so exploited is not_stated, although KEV listing generally implies known exploitation. (extract)
- [data_note] CVE-2023-45648: the text contains an empty reference after 'For more information, please see:'. (extract)
- [data_note] CVE-2022-51036 and CVE-2023-54427 carry older-year CVE ids but were published in 2026-12; verify the ids. (extract)
- [data_note] The KEV texts reference 'BOD 26-04', which differs from the usual KEV boilerplate (BOD 22-01); verify. (extract)
- [data_note] All stories come from the CISA KEV feed, but none of the texts explicitly states the vulnerability is exploited, so exploited is marked not_stated. (extract)
- [data_note] CVE-2025-29927 (Next.js): text begins with a stray double-quote character and its remediation line references BOD 22-01 while the links reference BOD 26-04; possible formatting/inconsistency issue. (extract)
- [data_note] CVE-2025-4123 (Grafana): a reference URL also mentions cve-2025-3580 (lowercase, in a Grafana blog URL); it is not described in the story text and was not listed as an affected CVE. (extract)
- [data_note] CVE-2025-54249 (Adobe Experience Manager): the description sentence ends without a period ('unauthorized read access'), possibly truncated. (extract)
- [data_note] The KEV entries (CVE-2026-0342, CVE-2026-105519, CVE-2026-120017, CVE-2026-123903) do not explicitly state in their text that the vulnerability is exploited, so exploited is 'not_stated' even though KEV listing generally implies known exploitation. (extract)
- [data_note] For the KEV stories the CVE id appears only in the reference URLs, not in the descriptive prose. (extract)
- [data_note] Titles of the NVD stories are truncated with '...'; the full text is available in the text field. (extract)
- [data_note] CVE-2026-0342 uses a 4-digit sequence number while the other stories use 6-digit numbers; both are valid formats but worth confirming. (extract)
- [data_note] The three KEV stories (CVE-2026-131524, CVE-2026-131530, CVE-2026-133146) come from CISA KEV, but their text does not explicitly state exploitation, so exploited is marked not_stated. (extract)
- [data_note] The vendor Microsoft is not named in the NVD texts for Azure Center for SAP Solutions and SQL Server; it is inferred from the product names. (extract)
- [data_note] The NVD texts for the SQL Server and Azure stories are brief and give no affected versions or fix details. (extract)
- [data_note] CVE-2026-133381, -133382 and -133383 have identical text; CVE-2026-133386 differs only in saying 'unauthorized' rather than 'authorized' attacker. (extract)
- [data_note] Six stories come from the CISA KEV feed, but their text does not explicitly state exploitation, so exploited is not_stated. (extract)
- [data_note] CVE-2026-137830: the vendor is not named in the text, only the product HEOS (AIOS-6). (extract)
- [data_note] KEV stories (TeamCity, Azure API Management, Vite, ONLYOFFICE, FortiWeb) give no affected or fixed version ranges in the text. (extract)
- [data_note] CVE-2026-140097: the reference list begins with an empty entry ('please see: ;'), possibly a missing link. (extract)
- [data_note] The KEV-sourced stories (CVE-2026-142748, CVE-2026-144435, CVE-2026-145693, CVE-2026-145705, CVE-2026-145717) do not explicitly state exploitation in their text, so exploited is not_stated despite the KEV source. (extract)
- [data_note] CVE-2026-143935 and CVE-2026-145892 state a public exploit has been disclosed and 'may be used', which is not a statement of actual exploitation. (extract)
- [data_note] CVE-2026-143944: the text does not name the vendor; 'HEOS' is used as the vendor placeholder. (extract)
- [data_note] CVE-2026-145693: the text says the permanent security update is not yet available; only mitigations are currently recommended. (extract)
- [data_note] CVE-2026-147577 comes from the CISA KEV feed, but its text does not explicitly state exploitation, so exploited is marked not_stated. Its CVE id appears only in the NVD reference URL. (extract)
- [data_note] CVE-2026-147577 does not list affected versions of FortiAnalyzer or FortiManager. (extract)
- [data_note] CVE-2026-151302 and CVE-2026-151621 say a public exploit is available but do not state active exploitation. (extract)
- [data_note] CVE-2026-151302 and CVE-2026-151621 describe the vulnerable processing as unknown. (extract)
- [data_note] CVE-2026-151754 (Barracuda ESG) is sourced from CISA KEV, but its text does not explicitly state exploitation, so exploited is marked not_stated. (extract)
- [data_note] Several NVD stories say a public exploit exists and 'may be used'. That is not a statement of active exploitation. (extract)
- [data_note] CVE-2026-154269 comes from the CISA KEV feed, but its text does not explicitly state exploitation, so exploited is not_stated. (extract)
- [data_note] CVE-2026-154140 and CVE-2026-154860 state a public exploit exists, but not that exploitation has occurred. (extract)
- [data_note] CVE-2026-154632 text does not name the vendor; 'Red Hat' is inferred for 3scale Operator. (extract)
- [data_note] CVE-2026-154162 version range '2.0.20 before 3.0.2' is unusual and may be unclear. (extract)
- [data_note] CVE-2026-154860 version string '6.1 B20240815/7.0 B20260212' is ambiguous about which versions are affected. (extract)
- [data_note] CVE-2026-18160: version range '4.0.6.0 through 4.0.6.0 iFix6' is unusual; confirm exact affected versions with the IBM advisory. (extract)
- [data_note] CVE-2026-52910: text says an attacker 'may exploit' the vulnerability, which describes capability, not confirmed exploitation. (extract)
- [data_note] KEV-sourced stories (CVE-2026-23871, CVE-2026-41225, CVE-2026-52910, CVE-2026-58072, CVE-2026-58073) do not explicitly state exploitation in their text, so exploited is marked not_stated. (extract)
- [data_note] CVE-2026-73689: the vendor of ICTBroadcast is not named in the text; the product name was used as vendor. (extract)
- [data_note] The IIS alert (AL26-031) text is cut off at the end ('investigate potential[cut]'). (extract)
- [data_note] The IIS alert lists Windows 11 Version 24H2, 25H2 and 26H2 twice each with different fixed versions (e.g. 10.0.26100.10251 and 10.0.26100.10187); which build applies to which servers is unclear. (extract)
- [data_note] The Apache Traffic Server advisory (AV26-1280) names no CVE ids. (extract)
- [data_note] The Acronis advisory AV26-1281 describes two local privilege escalation issues but does not map them to the two CVE ids it names. (extract)
- [data_note] For CVE-2026-87887, the CVE id appears in the text only in the NVD reference URL. (extract)
- [data_note] Fortinet AV26-1256: FortiAuthenticator version 'Prior to or equal to 86.6.11' is likely a typo (possibly 6.6.11). (extract)
- [data_note] Fortinet AV26-1256: CVE-2026-142383 exploitation is only implied by its addition to CISA KEV; the advisory does not map CVEs to specific products. (extract)
- [data_note] F5 AV26-461: exploitation of CVE-2026-41225 is inferred only from CISA KEV addition; the text does not say which listed product the CVE affects, and most versions are given as 'multiple versions'. (extract)
- [data_note] Dell AV26-1263: version text 'Prior to 1.18.0 or later' is ambiguous; no CVE ids given. (extract)
- [data_note] Apple AV26-1266: affected versions for iOS and iPadOS are listed as both 'Prior to 26.7.4' and 'Prior to 27.3'; product names 'MacOS Golden Gate' and 'XcodeOS' are unusual and should be verified; no CVE ids given. (extract)
- [data_note] GitLab AV26-1267 and Apple AV26-1266 contain no CVE ids in the text. (extract)
- [data_note] AV26-1260: affected products are Windows versions, but the referenced CVE-2026-105519 title names Microsoft Internet Information Services Remote Code Execution; IIS is a Windows component, so the exact affected product scope should be confirmed. (extract)
- [data_note] AV26-1243: the text does not say which listed products are affected by the KEV-listed CVE-2026-142748 and CVE-2026-145705; only a subset of the long product list was extracted. (extract)
- [data_note] AV26-1243: product list contains both 'Windows 11 Version 26H1' and 'Windows 11 version 26H1', a likely duplicate. (extract)
- [data_note] AV26-1274: 'Prior to NPC VNF 23.8 (inclusive)' is contradictory wording; unclear whether 23.8 itself is affected. (extract)
- [data_note] AV26-1261: the out-of-bounds read item has no tracking identifier in the text; no CVE ids given for MongoDB, Chrome, Firefox or JetBrains AV26-1272. (extract)
- [data_note] Oracle AV26-1270: the product list is run together without separators, so product boundaries are ambiguous; only a subset of the ~55 listed products was extracted, and no CVE ids or versions are given. (extract)
- [data_note] PostgreSQL AV26-1262: title says PostgreSQL but the only affected product listed is pgAdmin 4 (vendor pgadmin.org). (extract)
- [data_note] Progress AV26-1265: affected version 'Prior to or equal to v6.1.x' is imprecise. (extract)
- [data_note] SAP AV26-1137: the text does not state which product CVE-2026-120017 affects; exploitation is inferred only from its addition to CISA KEV. Vendor written as 'SAP_SE'. (extract)
- [data_note] SAP AV26-1137: Internet Graphics Service versions list '7.20_EX2' in one entry and '7.20_EXT2' in another, likely a typo. (extract)
- [data_note] Red Hat AV26-1264: CVE-2026-123146 and CVE-2026-86329 are not mapped to specific products in the text. (extract)
- [data_note] Tenable AV26-1283: affected versions listed as 'Prior to 6.8.0 Prior to 6.9.1 Prior to 6.10.0' while the patch title says it is for versions 6.8.0, 6.9.1, 6.10.0; exact affected range is unclear. (extract)
- [data_note] Veeam AV26-777: Update 2 sentence is missing a verb ('CISA CVE-2026-58072 and CVE-2026-58073 to their KEV Database'), presumably 'added'. (extract)
- [data_note] VMware AV26-1203: 'Version 7.0' is listed without a product or version bound; also CVE-2026-123910 is mentioned only as exploited without further detail. (extract)
- [data_note] VMware AV26-1279: Telco Cloud Platform versions 'Prior to 5.0.x Prior to 5.1.x' are unclear. (extract)
- [data_note] Zimbra AV26-1282: affected range is 'Prior to or equal to 10.1.23' but the referenced release notes are for 10.1.23; fixed version is unclear. No CVE ids given. (extract)
- [data_note] SonicWall AV26-1277: no CVE ids listed in the text. (extract)
- [data_note] None of the five stories include CVE identifiers in their text. (extract)
- [data_note] Keycloak story (10966) gives no affected or fixed version information. (extract)
- [ungrounded] removed Oracle Fusion Middleware Service Delivery Platform: the quote does not name the product (CVE-2026-127430)
- [ungrounded] removed Oracle Oracle Database Server (Oracle Text): the quote does not name the product (CVE-2026-127506)
- [ungrounded] removed Cisco Secure Firewall Threat Defense (FTD) Software: the quote does not name the product (CVE-2026-131524)
- [ungrounded] removed GitLab GitLab Enterprise Edition (EE): the quote does not name the product (RSS:cccs:https://cyber.gc.ca/en/alerts-advisories/gitlab-security-advisory-av26-1267)
- [ungrounded] removed SAP SAP Cloud SDK for AI (JavaScript): the quote does not name the product (RSS:cccs:https://cyber.gc.ca/en/alerts-advisories/sap-security-advisory-november-2026-monthly-rollup-av26-1137)
