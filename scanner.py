"""Check managed servers for unexpected or missing open TCP ports."""

import argparse
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.message import EmailMessage
from html import escape
from pathlib import Path

BASE = Path(__file__).resolve().parent


def read_json(path):
    with Path(path).open(encoding="utf-8-sig") as file:
        try:
            return json.load(file)
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc


def valid_email(addr):
    return isinstance(addr, str) and bool(re.fullmatch(r"[^@\s,<>]+@[^@\s,<>]+", addr))


def validate(config, servers):
    if not isinstance(servers, list) or not servers:
        raise ValueError("Server configuration must contain a nonempty servers list")
    seen = set()
    for server in servers:
        host = server["host"]
        if not isinstance(host, str) or "%" in host:
            raise ValueError(f"Invalid host: {host}")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or not all(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                for label in host.split(".")
            ) or re.fullmatch(r"[0-9.-]+", host):
                raise ValueError(f"Expected a single DNS name or IP address: {host}")
        if host.lower() in seen:
            raise ValueError(f"Duplicate host: {host}")
        seen.add(host.lower())
        addresses = server.get("recipients")
        if not isinstance(addresses, list) or not addresses or not all(map(valid_email, addresses)):
            raise ValueError(f"Missing or invalid recipients list for {host}")
        for key in ("allowed_ports", "required_ports"):
            ports = server.get(key, [] if key == "required_ports" else None)
            if not isinstance(ports, list) or any(
                type(p) is not int or not 1 <= p <= 65535 for p in ports
            ):
                raise ValueError(f"{host}: {key} must be a list of integers from 1 to 65535")

    if "admin_email" in config and not valid_email(config["admin_email"]):
        raise ValueError("Invalid email address in admin_email")
    smtp = config["smtp"]
    if smtp["security"] not in ("starttls", "ssl"):
        raise ValueError("smtp.security must be starttls or ssl")
    if not isinstance(smtp["host"], str) or not smtp["host"].strip():
        raise ValueError("Missing SMTP server address")
    if type(smtp["port"]) is not int or not 1 <= smtp["port"] <= 65535:
        raise ValueError("Invalid SMTP port")
    if not valid_email(smtp["sender"]):
        raise ValueError("Invalid email address in smtp.sender")
    timeout = config["scan_timeout_seconds"]
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("scan_timeout_seconds must be a positive integer")


def open_ports(xml, required=None):
    root = ET.fromstring(xml)
    ports = root.find("./host/ports")
    if ports is None or root.find("./runstats/finished[@exit='success']") is None:
        raise ValueError("Nmap returned incomplete results")
    entries = ports.findall("port")
    groups = ports.findall("extraports")
    count = len(entries) + sum(int(group.attrib["count"]) for group in groups)
    expected = 65535 if required is None else len(required)
    if count != expected or any(group.get("state") == "open" for group in groups):
        raise ValueError("Could not verify results for all requested TCP ports")
    if required is not None:
        reported = {int(port.attrib["portid"]) for port in entries}
        if len(reported) != len(entries) or not reported <= required:
            raise ValueError("Unexpected TCP port list in quick scan results")
    return {int(port.attrib["portid"]) for port in entries
            if port.find("state[@state='open']") is not None}


def scan(host, timeout, required=None):
    address = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
    ports = "-p-" if required is None else "-p" + ",".join(map(str, sorted(required)))
    args = ["nmap", "-sT", "-Pn", "-n", ports, "-oX", "-"]
    if ":" in address:
        args.append("-6")
    result = subprocess.run([*args, address], capture_output=True, timeout=timeout)
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip() or
                         f"Nmap exited with code {result.returncode}")
    return open_ports(result.stdout, required)


def format_ports(ports):
    return ", ".join(map(str, sorted(ports))) or "None"


def build_message(sender, server, title, detail):
    host = server["host"]
    required = set(server.get("required_ports", []))
    rows = [
        ("Server", host),
        ("Scan time", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")),
        ("Allowed TCP ports", format_ports(set(server["allowed_ports"]) | required)),
        ("Required TCP ports", format_ports(required)),
        (title, detail),
    ]
    message = EmailMessage()
    message["Subject"] = f"[Nmap] {host} - {title}"
    message["From"] = sender
    message["To"] = ", ".join(server["recipients"])
    message.set_content("\n".join(f"{label}: {value}" for label, value in rows))
    table = []
    for label, value in rows:
        color = "#FFF0DC" if label == title else "#FFFFFF"
        table.append(
            f'<tr bgcolor="{color}"><th scope="row" align="left">{escape(label)}</th>'
            f'<td>{escape(value)}</td></tr>'
        )
    message.add_alternative(
        '<!doctype html><html lang="en"><body>'
        '<table border="0" cellpadding="10" cellspacing="1" bgcolor="#CDD8E3">'
        '<thead><tr bgcolor="#DDECF8"><th colspan="2" align="left">'
        'Nmap &middot; TCP port monitor</th></tr></thead>'
        f'<tbody>{"".join(table)}</tbody></table></body></html>',
        subtype="html",
    )
    return message


def send(config, server, title, detail):
    smtp = config["smtp"]
    if smtp.get("username"):
        password = os.getenv(smtp["password_env"])
        if not password:
            raise ValueError(f"Missing SMTP password in environment variable {smtp['password_env']}")
    message = build_message(smtp["sender"], server, title, detail)
    admin = config.get("admin_email")
    if admin and all(admin.casefold() != addr.casefold() for addr in server["recipients"]):
        message["Bcc"] = admin
    context = ssl.create_default_context()
    if smtp["security"] == "ssl":
        client = smtplib.SMTP_SSL(smtp["host"], smtp["port"], timeout=30, context=context)
    else:
        client = smtplib.SMTP(smtp["host"], smtp["port"], timeout=30)
    with client:
        if smtp["security"] == "starttls":
            client.starttls(context=context)
        if smtp.get("username"):
            client.login(smtp["username"], password)
        refused = client.send_message(message)
        if refused:
            raise ValueError("SMTP server rejected these addresses: " + ", ".join(refused))


def port_alert(server, observed):
    required = set(server.get("required_ports", []))
    allowed = set(server["allowed_ports"]) | required
    issues = []
    unexpected = observed - allowed
    if unexpected:
        issues.append(("Unexpected open TCP ports", format_ports(unexpected)))
    missing = required - observed
    if missing:
        issues.append(("Required TCP ports not detected as open", format_ports(missing)))
    if not issues:
        return None
    if len(issues) == 1:
        return issues[0]
    return "Unexpected and missing TCP ports", "; ".join(
        f"{label}: {ports}" for label, ports in issues
    )


def main(dry_run=False, config_path=BASE / "config.json", scan_path=BASE / "scan.json",
         mode="full"):
    config = read_json(config_path)
    servers = read_json(scan_path)["servers"]
    validate(config, servers)
    has_alerts = False
    failed = False
    for server in servers:
        host = server["host"]
        required = set(server.get("required_ports", [])) if mode == "quick" else None
        if required is not None and not required:
            print(f"{host}: quick scan skipped (no required TCP ports)")
            continue
        print(f"Scanning {host} ({mode})...", flush=True)
        try:
            observed = scan(host, config["scan_timeout_seconds"], required)
        except (OSError, ValueError, ET.ParseError, subprocess.TimeoutExpired, KeyError) as exc:
            failed = True
            title, detail = "Scan failed", str(exc)
        else:
            alert = port_alert(server, observed)
            if alert is None:
                print(f"{host}: no TCP port alerts")
                continue
            title, detail = alert
        if mode == "quick":
            title = f"Quick scan - {title}"
        print(f"{host}: {title}: {detail}")
        has_alerts = True
        if not dry_run:
            try:
                send(config, server, title, detail)
                print(f"{host}: SMTP server accepted the alert.")
            except (OSError, ValueError, smtplib.SMTPException) as exc:
                failed = True
                print(f"{host}: email delivery failed: {exc}", file=sys.stderr)
    return 2 if failed else int(has_alerts)


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=BASE / "config.json", metavar="FILE",
                        help="SMTP and timeout settings (default: config.json beside the script)")
    parser.add_argument("--scan", type=Path, default=BASE / "scan.json", metavar="FILE",
                        help="Server list (default: scan.json beside the script)")
    parser.add_argument("--dry-run", action="store_true", help="Run the scan without sending email")
    parser.add_argument("--mode", choices=("quick", "full"), default="full",
                        help="Check required TCP ports only or all TCP ports (default: full)")
    args = parser.parse_args(argv)
    try:
        return main(args.dry_run, args.config, args.scan, args.mode)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, KeyError, smtplib.SMTPException) as error:
        print(f"Configuration or email delivery error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(cli())
