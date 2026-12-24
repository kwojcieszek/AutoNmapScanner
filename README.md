# TCP port monitor

The monitor checks TCP ports 1–65535 on each configured server. Unexpected open ports, missing required ports and scan failures trigger email alerts to the recipients assigned to that server. Each run sends a new alert if the issue persists.

## Setup

Install Python 3.10 or later and make sure `nmap` is on your PATH. The script uses only the Python standard library.

Copy `scan.sample.json` to `scan.json` and list in it the servers you are authorized to scan. Each server needs at least one email address in `recipients`. Recipients of the same alert can see each other's addresses.

- `allowed_ports` lists ports that may be open. Use `[]` if there are no optional ports.
- `required_ports` lists ports that must be open. They are automatically allowed. This list defaults to `[]`.

An open port outside both lists triggers an alert. If a port appears in both lists, it is required.

```json
{
  "servers": [
    {
      "host": "web.example.org",
      "allowed_ports": [80],
      "required_ports": [443],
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

Set `admin_email` at the top level of `config.json` to the administrator's email address. The administrator receives a blind copy of every port alert and scan failure across all servers, unless already listed in that server's `recipients`. Older configurations without this field continue to notify only the server recipients.

## Run in PowerShell

The default `--mode full` checks all 65,535 TCP ports. Use `--mode quick` to check only each server's `required_ports`. Quick scans skip servers with no required ports and cannot detect unexpected open ports. Both modes send alerts for missing required ports and scan failures.

Choose one command to run a single scan.

```powershell
python scanner.py --mode quick
python scanner.py --mode full
```

Use `--config` for SMTP and timeout settings and `--scan` for the server list. Both accept absolute paths or paths relative to the current working directory. If you omit either option, the script reads the corresponding file (`config.json` or `scan.json`) from its own directory.

Run a real scan with email disabled.

```powershell
python scanner.py --config ".\config.json" --scan ".\scan.json" --dry-run
```

To enable alerts, enter your SMTP password for the current session and run the monitor. Replace the example username with your SMTP username. Skip the first command if authentication is disabled.

```powershell
$env:NMAP_SMTP_PASSWORD = (Get-Credential -UserName 'monitor@example.com' -Message 'SMTP password').GetNetworkCredential().Password
python scanner.py --config ".\config.json" --scan ".\scan.json"
```

In the example, port 80 is optional on the web server. If port 443 is missing and port 22 is open, the monitor reports both issues in one email.

Closed and filtered ports count as missing after a successful scan. A firewall or an unreachable host can hide a running service. A failed scan generates a scan error only.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No port alerts |
| 1 | Unexpected or missing TCP ports detected |
| 2 | Configuration, scan or email delivery error |

Run the offline tests with `python -m unittest`.
