# TCP port monitor

The monitor checks TCP ports 1–65535 on each configured server. If it finds an unexpected open port or a scan fails, it emails only the recipients assigned to that server. Each run sends a new alert if the issue persists.

## Setup

Install Python 3.10 or later and make sure `nmap` is on your PATH. The script uses only the Python standard library and reads both JSON files from its own directory.

Copy `scan.sample.json` to `scan.json` and list in it the servers you are authorized to scan. Each server needs at least one email address in `recipients`. Recipients of the same alert can see each other's addresses. An empty `allowed_ports` list triggers an alert for any open TCP port.

```json
{
  "servers": [
    {
      "host": "web.example.org",
      "allowed_ports": [80, 443],
      "recipients": ["web@example.org", "admin@example.org"]
    },
    {
      "host": "db.example.org",
      "allowed_ports": [5432],
      "recipients": ["db@example.org"]
    }
  ]
}
```

For a DNS name, the monitor uses the first address returned by the operating system. List each IP address separately to check every address.

Copy `config.sample.json` to `config.json` and set in it the SMTP host, port, sender and username. Choose `starttls` (usually port 587) or `ssl` (TLS from the start, usually port 465). If the server requires no authentication, set `username` to an empty string. The `password_env` setting names the environment variable containing the password. The `scan_timeout_seconds` setting limits how long Nmap can run per server.

## Run in PowerShell

From the project directory, run a real scan with email disabled.

```powershell
python scanner.py --dry-run
```

To enable alerts, enter your SMTP password for the current session and run the monitor. Replace the example username with your SMTP username. Skip the first command if authentication is disabled.

```powershell
$env:NMAP_SMTP_PASSWORD = (Get-Credential -UserName 'monitor@example.com' -Message 'SMTP password').GetNetworkCredential().Password
python scanner.py
```

Only ports reported as `open` trigger port alerts. Filtered ports do not trigger alerts. A firewall or an unreachable host can hide services from the scanner.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No unexpected open ports detected |
| 1 | Unexpected open ports detected |
| 2 | Configuration, scan or email delivery error |

Run the offline tests with `python -m unittest`.
