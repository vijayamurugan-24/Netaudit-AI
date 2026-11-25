import re
import pandas as pd

RULES = {
    "Cisco IOS": [
        {
            "id": "CIS-1.1.1",
            "control": "Disable Plaintext Enable Password",
            "severity": "Critical",
            "pattern": r"^enable password\s+",
            "fail_if_found": True,
            "remediation": "no enable password\nenable secret 9 <STRONG_PASSWORD>",
            "fallback_insight": "Plaintext 'enable password' uses weak reversible obfuscation. Replace with Type 8/9 'enable secret'."
        },
        {
            "id": "CIS-2.1.2",
            "control": "Disable Unencrypted Telnet on VTY",
            "severity": "High",
            "pattern": r"transport input.*telnet",
            "fail_if_found": True,
            "remediation": "line vty 0 4\n transport input ssh",
            "fallback_insight": "Telnet transmits credentials in cleartext. Restrict VTY lines strictly to SSHv2."
        },
        {
            "id": "CIS-3.1.4",
            "control": "Disable Default SNMP 'public' Community",
            "severity": "High",
            "pattern": r"snmp-server community public",
            "fail_if_found": True,
            "remediation": "no snmp-server community public\nsnmp-server group AUDIT_GRP v3 priv",
            "fallback_insight": "Default SNMPv1/v2c community strings expose device telemetry. Migrate to SNMPv3 with authPriv."
        },
        {
            "id": "CIS-4.2.1",
            "control": "Enforce Central Syslog Server",
            "severity": "Medium",
            "pattern": r"^logging host\s+\d+\.\d+\.\d+\.\d+",
            "fail_if_found": False,
            "remediation": "logging host <SIEM_IP>\nlogging trap informational",
            "fallback_insight": "Local buffered logs are lost on reboot. Forward logs to an external SIEM for forensic integrity."
        },
        {
            "id": "CIS-5.1.1",
            "control": "Disable Unencrypted HTTP Server",
            "severity": "High",
            "pattern": r"^ip http server$",
            "fail_if_found": True,
            "remediation": "no ip http server\nip http secure-server",
            "fallback_insight": "Unencrypted HTTP management allows session hijacking. Enforce HTTPS only."
        }
    ],
    "Juniper Junos": [
        {
            "id": "CIS-JUN-1.1",
            "control": "Disable Root Login via SSH",
            "severity": "Critical",
            "pattern": r"root-login allow",
            "fail_if_found": True,
            "remediation": "set system services ssh root-login deny",
            "fallback_insight": "Direct root SSH access increases brute-force risk and obscures individual admin accountability."
        },
        {
            "id": "CIS-JUN-2.1",
            "control": "Disable Telnet Service",
            "severity": "High",
            "pattern": r"telnet;",
            "fail_if_found": True,
            "remediation": "delete system services telnet",
            "fallback_insight": "Cleartext Telnet service enabled on control plane. Remove Telnet and enforce SSH."
        }
    ],
    "Palo Alto PAN-OS": [
        {
            "id": "CIS-PAN-2.1",
            "control": "Disable HTTP Management Interface",
            "severity": "High",
            "pattern": r"<http>yes</http>",
            "fail_if_found": True,
            "remediation": "set deviceconfig system service disable-http yes",
            "fallback_insight": "Management plane allows unencrypted HTTP. Enforce HTTPS with a strong TLS certificate profile."
        },
        {
            "id": "CIS-PAN-2.2",
            "control": "Disable Telnet Management Interface",
            "severity": "Critical",
            "pattern": r"<telnet>yes</telnet>",
            "fail_if_found": True,
            "remediation": "set deviceconfig system service disable-telnet yes",
            "fallback_insight": "Telnet on management plane exposes firewall admin credentials in plaintext."
        }
    ]
}

def extract_hostname(config_text: str, default_name: str = "Unknown-Device") -> str:
    match = re.search(r"^(?:hostname|set system host-name)\s+([^\s;]+)", config_text, re.MULTILINE)
    if match:
        return match.group(1)
    xml_match = re.search(r"<hostname>([^<]+)</hostname>", config_text)
    if xml_match:
        return xml_match.group(1)
    return default_name

def evaluate_rules(config_text: str, vendor: str, device_name: str) -> pd.DataFrame:
    results = []
    for rule in RULES.get(vendor, []):
        match = re.search(rule["pattern"], config_text, re.MULTILINE)
        is_non_compliant = bool(match) if rule["fail_if_found"] else not bool(match)
        results.append({
            "Device": device_name,
            "Rule ID": rule["id"],
            "Control": rule["control"],
            "Severity": rule["severity"],
            "Status": "FAIL" if is_non_compliant else "PASS",
            "Matched Line": match.group(0).strip() if (match and rule["fail_if_found"]) else ("Missing required config" if is_non_compliant else "Verified"),
            "AI Risk & Remediation": rule["fallback_insight"] if is_non_compliant else "Compliant with baseline.",
            "Remediation CLI": rule["remediation"] if is_non_compliant else "None required"
        })
    return pd.DataFrame(results)