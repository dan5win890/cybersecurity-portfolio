# Investigating a Website Defacement with Splunk

**Author:** Daniel Olugbodi
**Tools:** Splunk Enterprise, SPL (Search Processing Language)
**Dataset:** Splunk Boss of the SOC v1 (BOTSv1), a public practice dataset of about 33 million log events

## Summary

An attacker took over the web server for imreallynotbatman.com, a site run by the fictional company Wayne Enterprises, and defaced it in about 46 minutes. The attacker used two IP addresses. One scanned the site for weaknesses, logged in and uploaded malware. The other guessed the admin password and hosted the image used to deface the site. I traced every stage of the attack in Splunk using web traffic, intrusion detection (Suricata) and Windows process (Sysmon) logs.

## Attack Timeline (August 10, 2016)

| Time | What happened | Source |
| --- | --- | --- |
| 16:36:45 | Attacker starts scanning the website with the Acunetix vulnerability scanner | 40.80.148.42 |
| 16:45:21 | Brute-force attack starts on the Joomla admin login page | 23.22.63.114 |
| 16:46:51 | Brute-force attack ends after 412 passwords in 90 seconds | 23.22.63.114 |
| 16:48:05 | Attacker logs in with the username `admin` and password `batman` | 40.80.148.42 |
| 16:52:47 | Attacker uploads `3791.exe` and `agent.php` to the server | 40.80.148.42 |
| 16:56:18 | `3791.exe` runs on the server and opens command prompts | Web server (192.168.250.70) |
| 17:10:21 | Server downloads the defacement image from the attacker's site | 23.22.63.114 |
| 17:22:27 | Last traffic from the attacker | 40.80.148.42 |

## How I Found It

### 1. Reconnaissance: who scanned the site?

I searched for all traffic mentioning the website and counted it by source IP. One outside address sent 71% of the traffic, which is what an automated scanner looks like.

```
index=botsv1 imreallynotbatman.com
```

I then found the scanner's name in the intrusion detection logs. One request contained the string `acunetix_wvs_security_test`, which identifies the Acunetix Web Vulnerability Scanner.

![Source IPs hitting the website](screenshots/recon-src-ip.png)

### 2. Break-in: how did the attacker get the password?

Logins send data to a server as POST requests, so I filtered for POST requests that contained a password. One IP sent 412 of them to the admin login page, each with a different password from a list of common passwords. That is a brute-force (dictionary) attack.

```
index=botsv1 imreallynotbatman.com sourcetype=stream:http http_method=POST form_data=*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| stats count by password
| sort - count
```

Every password appeared once except `batman`, which appeared twice: once when the brute-force IP guessed it, and once when the attacker's main IP used it to log in.

![The successful login with admin / batman](screenshots/bruteforce-login.png)

### 3. Foothold: what did the attacker upload?

I looked for POST requests to the web server that carried a file. Four minutes after logging in, the attacker uploaded a Windows program, `3791.exe`, and a PHP script, `agent.php`.

```
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST "part_filename{}"="3791.exe"
| table _time src_ip src c_ip "part_filename{}"
```

![File upload from 40.80.148.42](screenshots/foothold-upload.png)

Sysmon process logs confirmed that `3791.exe` ran from the website folder (`C:\inetpub\wwwroot\joomla\`) and opened `cmd.exe` three times, which shows the attacker using it to run commands on the server.

```
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" 3791.exe "<EventID>1</EventID>"
| rex "Name='Image'>(?<program>[^<]+)"
| rex "MD5=(?<md5>[A-Fa-f0-9]{32})"
| table _time program md5
```

MD5 hash of `3791.exe`: `AAE3F5A29935E6ABCC2C2754D12A9AF0`


### 4. Defacement: what did the attacker change?

Web servers usually receive traffic rather than reach out to other sites, so I searched for traffic leaving the server. It contacted `prankglassinebracket.jumpingcrab.com` on port 1337 and downloaded `poisonivy-is-coming-for-you-batman.jpeg`, the image used to deface the site. That site's IP, 23.22.63.114, is the same address that ran the brute-force attack, which ties both IPs to one attacker.

```
index=botsv1 sourcetype=suricata src_ip=192.168.250.70 http.hostname="prankglassinebracket.jumpingcrab.com"
| table _time http.hostname http.url dest_ip
```

![Server downloading the defacement image](screenshots/defacement-image.png)

## Recommendations

| Attack stage | What would have stopped it |
| --- | --- |
| Scanning | Block known scanner traffic with a web application firewall (WAF) and alert on high request rates from one IP |
| Brute force | Lock accounts after 5 failed logins, require strong passwords, and add multi-factor authentication (MFA) to the admin page |
| Admin access | Limit the admin login page to internal or VPN addresses only |
| File upload | Block uploads of executable files (`.exe`, `.php`) and scan uploads for malware |
| Malware running | Use endpoint protection to block unknown programs from running in the web folder |
| Outbound download | Restrict the web server from connecting to unknown sites, and alert on traffic to unusual ports like 1337 |

## What I Learned

- How to start with a broad search and narrow it down using fields like source IP, page and request type.
- How the same event shows up in different logs under different field names, such as `src_ip` in network logs and `c_ip` in web server logs.
- How to pull values out of raw text with `rex` when Splunk doesn't label a field for me.
- How an attack moves through stages, and how each stage leaves evidence that points to the next one.
