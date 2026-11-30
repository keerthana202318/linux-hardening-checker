import ipaddress
import os
import subprocess
import platform
from datetime import datetime
from jinja2 import Environment, FileSystemLoader


def check_ssh_root_login():
    result = subprocess.run(
        ["sudo", "sshd", "-T"],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        return "UNKNOWN", "Could not read SSH configuration", "Check OpenSSH installation"

    for line in result.stdout.splitlines():
        parts = line.split()

        if len(parts) == 2 and parts[0] == "permitrootlogin":
            value = parts[1].lower()

            if value == "no":
                return "PASS", "Root SSH login disabled", "No action needed"

            if value == "prohibit-password":
                return "REVIEW", "Root password login disabled; key login may be allowed", "Set PermitRootLogin no if root SSH access is not required"

            return "FAIL", f"Root SSH login setting is {value}", "Set PermitRootLogin no if root SSH access is not required"

    return "UNKNOWN", "PermitRootLogin setting not found", "Inspect SSH configuration"


def check_firewall():
    result = subprocess.run(
        ["sudo", "ufw", "status"],
        capture_output=True,
        text=True
    )

    if "Status: active" in result.stdout:
        return "PASS", "Firewall is active", "No action needed"

    if "Status: inactive" in result.stdout:
        return "FAIL", "Firewall is inactive", "Review firewall rules before enabling UFW"

    return "UNKNOWN", "Firewall status unknown", "Inspect firewall configuration"


def check_shadow_permissions():
    path = "/etc/shadow"

    if not os.path.exists(path):
        return "UNKNOWN", "Shadow file not found", "Inspect account configuration"

    permissions = oct(os.stat(path).st_mode & 0o777)

    if permissions in ("0o640", "0o600"):
        return "PASS", f"Permissions: {permissions}", "No action needed"

    return "FAIL", f"Permissions: {permissions}", "Restrict access to /etc/shadow"


def check_ssh_password_authentication():
    result = subprocess.run(
        ["sudo", "sshd", "-T"],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        return "UNKNOWN", "Could not read SSH configuration", "Check OpenSSH installation"

    for line in result.stdout.splitlines():
        parts = line.split()

        if len(parts) == 2 and parts[0] == "passwordauthentication":
            value = parts[1].lower()

            if value == "no":
                return "PASS", "Password authentication disabled", "No action needed"

            if value == "yes":
                return "FAIL", "Password authentication enabled", "Consider disabling password authentication after configuring and testing SSH keys"

    return "UNKNOWN", "PasswordAuthentication setting not found", "Inspect SSH configuration"


def check_open_ports():
    try:
        result = subprocess.run(
            ["sudo", "ss", "-H", "-tulpn"],
            capture_output=True,
            text=True,
            check=True
        )

        ports = []

        for line in result.stdout.splitlines():
            parts = line.split()

            if len(parts) < 6:
                continue

            protocol = parts[0].upper()
            state = parts[1].upper()
            address_port = parts[4]

            try:
                address, port = address_port.rsplit(":", 1)
            except ValueError:
                continue

            process_info = " ".join(parts[6:]) if len(parts) > 6 else "Unknown"

            if '(("' in process_info:
                process = process_info.split('(("', 1)[1].split('"', 1)[0]
            else:
                process = "Unknown"

            clean_address = address.split("%")[0].strip("[]")

            if clean_address in ("0.0.0.0", "::", "*"):
                exposure = "All Interfaces"
            else:
                try:
                    ip = ipaddress.ip_address(clean_address)
                    if ip.is_loopback:
                        exposure = "Localhost Only"
                    else:
                        exposure = "Specific Interface"
                except ValueError:
                    exposure = "Specific Interface"

            ports.append({
                "protocol": protocol,
                "address": address,
                "port": port,
                "state": state,
                "process": process,
                "exposure": exposure
            })

        if not ports:
            return "PASS", [], "No listening network ports found"

        return (
            "REVIEW",
            ports,
            "Review services exposed on network interfaces and disable unnecessary services"
        )

    except Exception as error:
        return "UNKNOWN", str(error), "Check network socket utilities"

def main():
    print("=" * 55)
    print("LINUX HARDENING AND COMPLIANCE CHECKER")
    print("=" * 55)

    security_checks = [
        ("SSH Root Login", check_ssh_root_login, "HIGH"),
        ("Firewall Status", check_firewall, "HIGH"),
        ("Shadow File Permissions", check_shadow_permissions, "HIGH"),
        ("SSH Password Authentication", check_ssh_password_authentication, "MEDIUM"),
        ("Open Network Ports", check_open_ports, "MEDIUM")
    ]

    checks = []

    for name, function, severity in security_checks:
        try:
            status, details, recommendation = function()
        except Exception as error:
            status = "UNKNOWN"
            details = str(error)
            recommendation = "Investigate this check"

        checks.append({
            "name": name,
            "status": status,
            "severity": severity,
            "details": details,
            "recommendation": recommendation
        })

    passed = sum(c["status"] == "PASS" for c in checks)
    failed = sum(c["status"] == "FAIL" for c in checks)
    review = sum(c["status"] in ("REVIEW", "UNKNOWN") for c in checks)

    env = Environment(loader=FileSystemLoader("templates"))
    template = env.get_template("report.html")

    html = template.render(
        machine=platform.node(),
        os_name=platform.platform(),
        scan_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        checks=checks,
        passed=passed,
        failed=failed,
        review=review
    )

    os.makedirs("reports", exist_ok=True)

    filename = datetime.now().strftime("security_report_%Y%m%d_%H%M%S.html")
    filepath = os.path.join("reports", filename)

    with open(filepath, "w") as file:
        file.write(html)

    print("\nSECURITY AUDIT COMPLETED")
    print("Passed:", passed)
    print("Failed:", failed)
    print("Needs Review:", review)
    print("Total Checks:", len(checks))
    print("\nHTML Report generated:", filepath)


if __name__ == "__main__":
    main()
