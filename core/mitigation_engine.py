import time
from database.models import IncidentModel, MitigationModel

class MitigationEngine:
    RULE_MATRIX = {
        "DoS / DDoS": {
            "threat_name": "Distributed Denial of Service / SYN Flood Attack",
            "severity": "Critical",
            "risk_score": 9.5,
            "cwe_id": "CWE-400: Uncontrolled Resource Consumption",
            "objective": "Exhaust target server network buffers and CPU state tables.",
            "steps": [
                "1. Drop all inbound traffic from source IP at perimeter edge firewall.",
                "2. Enable kernel SYN Cookies to withstand half-open TCP connection floods.",
                "3. Configure upstream BGP flowspec / scrub center diversion if traffic exceeds link capacity.",
                "4. Restrict SYN packet rate limit on the destination listener port."
            ],
            "firewall_rules": {
                "linux_iptables": "iptables -I INPUT -s {src_ip} -j DROP",
                "linux_nftables": "nft add element inet filter blackhole {{ {src_ip} }}",
                "windows_netsh": 'netsh advfirewall firewall add rule name="NIDS_BLOCK_{src_ip}" dir=in action=block remoteip={src_ip}',
                "cisco_acl": "access-list 100 deny ip host {src_ip} any"
            },
            "host_isolation_command": "netsh advfirewall firewall add rule name=\"NIDS_ISOLATE_HOST\" dir=out action=block remoteip=any",
            "port_inspection_guide": "Verify backlog queue capacity using: netstat -s | grep -i listen",
            "forensics_recommendation": "Dump pcap stream using: tcpdump -n -i any host {src_ip} -w dos_incident_{src_ip}.pcap"
        },
        "PortScan": {
            "threat_name": "Reconnaissance / Port Sweep Scan",
            "severity": "Medium",
            "risk_score": 6.0,
            "cwe_id": "CWE-200: Exposure of Sensitive Information",
            "objective": "Enumerate listening services and potential vulnerability entry points.",
            "steps": [
                "1. Implement temporary blackhole drop rule for scanner IP address.",
                "2. Audit open listening ports on the targeted host to disable unnecessary services.",
                "3. Enable TCP stealth scan drop rules (NULL, XMAS, FIN scans).",
                "4. Restrict ICMP port unreachable feedback to prevent reconnaissance timing."
            ],
            "firewall_rules": {
                "linux_iptables": "iptables -I INPUT -s {src_ip} -j DROP",
                "linux_nftables": "nft add element inet filter blackhole {{ {src_ip} }}",
                "windows_netsh": 'netsh advfirewall firewall add rule name="NIDS_SCANNER_BLOCK_{src_ip}" dir=in action=block remoteip={src_ip}',
                "cisco_acl": "access-list 100 deny ip host {src_ip} any"
            },
            "host_isolation_command": "Not required for reconnaissance phase; maintain perimeter block.",
            "port_inspection_guide": "Check active listening ports: netstat -ano | findstr LISTENING (Windows) or ss -tulpn (Linux)",
            "forensics_recommendation": "Review firewall rejected connection logs for sweep breadth analysis."
        },
        "Brute Force": {
            "threat_name": "Credential Brute Force / Password Guessing Attack",
            "severity": "High",
            "risk_score": 8.2,
            "cwe_id": "CWE-307: Improper Restriction of Excessive Authentication Attempts",
            "objective": "Unauthorized access to credentials on SSH, FTP, or RDP services.",
            "steps": [
                "1. Immediately block source IP address from accessing administrative authentication services.",
                "2. Verify whether any authentication attempt from this source succeeded in system auth logs.",
                "3. Force account password reset if targeted account shows successful session establishment.",
                "4. Enforce Multi-Factor Authentication (MFA) and Fail2ban threshold rate limiting."
            ],
            "firewall_rules": {
                "linux_iptables": "iptables -I INPUT -s {src_ip} -p tcp --dport {dst_port} -j DROP",
                "linux_nftables": "nft add element inet filter blackhole {{ {src_ip} }}",
                "windows_netsh": 'netsh advfirewall firewall add rule name="NIDS_BRUTE_FORCE_BLOCK_{src_ip}" dir=in action=block remoteip={src_ip} protocol=TCP localport={dst_port}',
                "cisco_acl": "access-list 100 deny tcp host {src_ip} any eq {dst_port}"
            },
            "host_isolation_command": "quarantine-host --target {src_ip} --revocation-token NIDS-BRUTE",
            "port_inspection_guide": "Examine failed login attempts in /var/log/auth.log or Windows Event Viewer (Event ID 4625).",
            "forensics_recommendation": "Extract targeted usernames list and notify security team of credential spraying attempt."
        },
        "Web Attack": {
            "threat_name": "Web Application Exploitation (SQLi / XSS / Path Traversal)",
            "severity": "High",
            "risk_score": 8.8,
            "cwe_id": "CWE-89 / CWE-79: Injection / Cross-site Scripting",
            "objective": "Exfiltrate database records or execute unauthorized commands via web parameters.",
            "steps": [
                "1. Add WAF rule and perimeter firewall drop for attacker source IP.",
                "2. Inspect web server request URI parameters and POST body contents.",
                "3. Verify backend database integrity and check for unauthorized data modification.",
                "4. Temporarily sanitize or patch vulnerable application endpoints."
            ],
            "firewall_rules": {
                "linux_iptables": "iptables -I INPUT -s {src_ip} -p tcp --dport {dst_port} -j DROP",
                "linux_nftables": "nft add element inet filter blackhole {{ {src_ip} }}",
                "windows_netsh": 'netsh advfirewall firewall add rule name="NIDS_WAF_BLOCK_{src_ip}" dir=in action=block remoteip={src_ip}',
                "cisco_acl": "access-list 100 deny ip host {src_ip} any"
            },
            "host_isolation_command": "docker stop vulnerable_web_container || systemctl restart nginx",
            "port_inspection_guide": "Search web access logs: grep '{src_ip}' /var/log/nginx/access.log | grep -E '(union|select|script|etc/passwd)'",
            "forensics_recommendation": "Preserve application access logs, database query audit trails, and web server memory."
        },
        "Botnet": {
            "threat_name": "Botnet C2 Beaconing / Host Infiltration",
            "severity": "Critical",
            "risk_score": 9.8,
            "cwe_id": "CWE-506: Embedded Malicious Code / C2 Communication",
            "objective": "Maintain persistence and receive Command & Control instructions.",
            "steps": [
                "1. CRITICAL: Instantly isolate compromised host from local internal network subnet.",
                "2. Blackhole Command & Control IP/domain at enterprise DNS sinkhole and gateway firewall.",
                "3. Perform live volatile memory acquisition (RAM dump) for rootkit / beacon analysis.",
                "4. Terminate unauthorized background processes and scan host with EDR."
            ],
            "firewall_rules": {
                "linux_iptables": "iptables -I OUTPUT -d {src_ip} -j DROP; iptables -I INPUT -s {src_ip} -j DROP",
                "linux_nftables": "nft add element inet filter blackhole {{ {src_ip} }}",
                "windows_netsh": 'netsh advfirewall firewall add rule name="NIDS_BOTNET_BLOCK_{src_ip}" dir=in action=block remoteip={src_ip}',
                "cisco_acl": "access-list 100 deny ip host {src_ip} any; access-list 100 deny ip any host {src_ip}"
            },
            "host_isolation_command": "netsh advfirewall firewall add rule name=\"NIDS_QUARANTINE\" dir=out action=block remoteip=0.0.0.0/0",
            "port_inspection_guide": "Find process ID owning C2 socket connection: netstat -ano | findstr {dst_port} followed by tasklist /fi \"PID eq <PID>\"",
            "forensics_recommendation": "Perform full memory capture using winpmem or LiME before powering down system."
        },
        "Uncategorized Malicious Flow": {
            "threat_name": "High-Confidence Anomalous / Rare Malicious Traffic (e.g., Heartbleed / Infiltration / Novel)",
            "severity": "High",
            "risk_score": 8.0,
            "cwe_id": "CWE-693 / General Intrusion Anomaly",
            "objective": "Unclassified malicious or rare exploit flow flagged with high confidence by the binary detector.",
            "steps": [
                "1. Inspect packet payload and service logs for {dst_ip}:{dst_port} to identify potential rare exploits (e.g., TLS Heartbleed, infiltration, or novel tooling).",
                "2. Apply temporary perimeter block for source IP {src_ip} pending analyst triage.",
                "3. Capture targeted packet trace to confirm attack vector and check for lateral movement.",
                "4. Escalate confirmed novel signatures to incident response and update detection rules."
            ],
            "firewall_rules": {
                "linux_iptables": "iptables -I INPUT -s {src_ip} -j DROP",
                "linux_nftables": "nft add element inet filter blackhole {{ {src_ip} }}",
                "windows_netsh": 'netsh advfirewall firewall add rule name="NIDS_ANOMALY_BLOCK_{src_ip}" dir=in action=block remoteip={src_ip}',
                "cisco_acl": "access-list 100 deny ip host {src_ip} any"
            },
            "host_isolation_command": "netsh advfirewall firewall add rule name=\"NIDS_TEMP_ISOLATE_{src_ip}\" dir=in action=block remoteip={src_ip}",
            "port_inspection_guide": "Inspect active connections to target port: netstat -ano | findstr {dst_port}",
            "forensics_recommendation": "Capture traffic for deep inspection: tcpdump -n -i any host {src_ip} -w uncategorized_incident_{src_ip}.pcap"
        }
    }

    @classmethod
    def get_recommendation(cls, attack_category, src_ip, dst_ip, src_port, dst_port):
        template = cls.RULE_MATRIX.get(attack_category, cls.RULE_MATRIX["Uncategorized Malicious Flow"])
        
        # Format firewall rules with actual IPs and Ports
        formatted_rules = {}
        for platform, rule in template["firewall_rules"].items():
            formatted_rules[platform] = rule.format(
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port or 0, dst_port=dst_port or 0
            )
            
        steps = [s.format(src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port) for s in template["steps"]]
        port_guide = template["port_inspection_guide"].format(src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port)
        forensics = template["forensics_recommendation"].format(src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port)
        isolation = template["host_isolation_command"].format(src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port)
        
        return {
            "threat_name": template["threat_name"],
            "severity": template["severity"],
            "risk_score": template["risk_score"],
            "cwe_id": template["cwe_id"],
            "objective": template["objective"],
            "steps": steps,
            "firewall_rules": formatted_rules,
            "host_isolation_command": isolation,
            "port_inspection_guide": port_guide,
            "forensics_recommendation": forensics
        }

    @classmethod
    def log_and_recommend(cls, flow_data, classification_result):
        """
        Logs incident to SQLite database and returns actionable mitigation guidance.
        """
        src_ip = flow_data.get("src_ip", "192.168.1.100")
        dst_ip = flow_data.get("dst_ip", "10.0.0.5")
        src_port = flow_data.get("src_port", 0)
        dst_port = flow_data.get("dst_port", 0)
        protocol = flow_data.get("protocol_name", "TCP")
        
        label = classification_result.get("predicted_label", "Anomaly")
        is_malicious = classification_result.get("is_malicious", False)
        confidence = classification_result.get("confidence", 0.0)
        severity = classification_result.get("severity", "Info")
        
        incident_id = None
        recommendation = None
        
        if is_malicious:
            recommendation = cls.get_recommendation(label, src_ip, dst_ip, src_port, dst_port)
            incident_id = IncidentModel.create(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                predicted_label=label,
                is_malicious=is_malicious,
                confidence=confidence,
                severity=severity,
                flow_summary=flow_data
            )
            
        return {
            "incident_id": incident_id,
            "classification": classification_result,
            "recommendation": recommendation
        }

    @classmethod
    def execute_mitigation(cls, incident_id, action_type, platform, executed_by="admin"):
        """
        Generates the recommended mitigation containment command and records it in the audit log.
        Advisory-only: does not automatically modify OS or network firewall rules.
        """
        incident = IncidentModel.get_by_id(incident_id)
        if not incident:
            return {"success": False, "message": "Incident not found"}
            
        recom = cls.get_recommendation(
            incident["predicted_label"],
            incident["src_ip"],
            incident["dst_ip"],
            incident["src_port"],
            incident["dst_port"]
        )
        
        if action_type == "firewall_block":
            syntax = recom["firewall_rules"].get(platform, recom["firewall_rules"]["windows_netsh"])
            target = incident["src_ip"]
        elif action_type == "host_isolation":
            syntax = recom["host_isolation_command"]
            target = incident["dst_ip"]
        else:
            syntax = recom["firewall_rules"]["windows_netsh"]
            target = incident["src_ip"]
            
        # Log to mitigation_actions (advisory-only: command generated and logged, not auto-executed)
        action_id = MitigationModel.create(
            incident_id=incident_id,
            action_type=action_type,
            target=target,
            command_syntax=syntax,
            executed_by=executed_by,
            status="Logged"
        )
        
        # Update incident status
        IncidentModel.update_status(
            incident_id=incident_id,
            status="Mitigated",
            mitigation_applied=f"Logged {action_type} command for {platform} (ID #{action_id})"
        )
        
        return {
            "success": True,
            "action_id": action_id,
            "incident_id": incident_id,
            "command_syntax": syntax,
            "target": target,
            "action_type": action_type,
            "status": "Logged"
        }

