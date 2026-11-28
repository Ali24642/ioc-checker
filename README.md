# IOC Checker

A beginner-friendly Python tool that checks **Indicators of Compromise (IOCs)** against your logs and files.

SOC teams receive threat intelligence feeds full of bad IPs, domains, and file hashes. One of the daily tasks is to answer: *"Did any of our machines talk to these, or do we have these files?"* This tool does exactly that.

## What it does

| Check | Input | Finds |
|-------|-------|-------|
| Log scan | proxy / firewall log | connections to known bad **IPs** and **domains** |
| File scan | a folder | files whose **SHA-256** hash matches known malware |

## Requirements

- Python 3.8+
- No extra libraries

## IOC file format

`samples/iocs.csv`:

```csv
type,value,description
ip,91.92.240.15,Known C2 server
domain,login-microsoft-verify.xyz,Phishing site
sha256,275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f,EICAR test file
```

## Usage

```bash
# scan a log file
python ioc_checker.py --iocs samples/iocs.csv --log samples/proxy.log

# scan a folder for malicious hashes
python ioc_checker.py --iocs samples/iocs.csv --folder samples/files

# both at once
python ioc_checker.py --iocs samples/iocs.csv --log samples/proxy.log --folder samples/files
```

## Example output

```
Loaded IOCs: 2 IPs, 2 domains, 2 hashes

[LOG SCAN] samples/proxy.log -> 5 match(es)
  line 3: DOMAIN login-microsoft-verify.xyz (Phishing site imitating Microsoft login (fake example))
    2026-11-20 09:15:02 10.0.0.21 GET http://login-microsoft-verify.xyz/office/auth.php 200
  line 4: DOMAIN login-microsoft-verify.xyz (Phishing site imitating Microsoft login (fake example))
    2026-11-20 09:15:09 10.0.0.21 POST http://login-microsoft-verify.xyz/office/submit.php 302
  line 6: IP 91.92.240.15 (Known C2 server (fake example))
    2026-11-20 11:20:31 10.0.0.57 CONNECT 91.92.240.15:443 200
  line 7: IP 91.92.240.15 (Known C2 server (fake example))
    2026-11-20 11:20:45 10.0.0.57 CONNECT 91.92.240.15:443 200
  line 8: DOMAIN free-crack-downloads.top (Malware distribution site (fake example))
    2026-11-20 13:05:10 10.0.0.34 GET http://free-crack-downloads.top/setup.exe 200

[FILE SCAN] samples/files -> 1 match(es)
  samples/files/invoice_scan.exe.txt
    SHA-256: 3c6666f421e79f4c263d648e87969dc4119db287da45750309d5afc7ea4354a1
    Known as: Fake trojan dropper used for this demo
```

## How a SOC analyst uses the result

- **Host 10.0.0.21** visited a phishing page and sent a POST -> credentials may be stolen, reset the user's password
- **Host 10.0.0.57** connected to a C2 server -> isolate the machine and start incident response
- **Matched file hash** -> quarantine the file and check where it came from

## Ideas to improve (next steps)

- Look up unknown IPs automatically with the VirusTotal or AbuseIPDB API
- Export results to CSV / JSON
- Support MD5 and SHA-1 hashes

> All IOCs and logs in this repo are fake and made for practice. The "malware" file is a harmless text file.
