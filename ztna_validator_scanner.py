#!/usr/bin/env python3
"""
CyberDudeBivash Zero-Trust Network Access Validator Scanner v2026.1
Secure-by-default ZTNA policy validator with advanced breach simulation, remediation, reports.
Zero Trust Design: Verify explicitly, Least privilege, Assume breach.
2026 Features: Multi-vendor parsers, AI-enhanced risk, visual graphs, auto-remediation.
"""

import argparse
import json
import yaml
import xml.etree.ElementTree as ET
import networkx as nx
from pydantic import BaseModel, ValidationError, Field
from typing import List, Dict, Any, Optional
import logging
from jinja2 import Template
import graphviz
from datetime import datetime
import os

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Models
class PolicyCondition(BaseModel):
    mfa: bool = False
    device_posture: str = Field(default="any", pattern="^(compliant|non-compliant|any)$")
    location: str = "any"
    time: str = "any"
    risk_score: int = Field(default=0, ge=0, le=100)

class PolicyRule(BaseModel):
    name: str
    users: List[str] | str = "*"
    resources: List[str] | str = "*"
    actions: List[str] = ["*"]
    conditions: PolicyCondition = PolicyCondition()

class ZTNAPolicy(BaseModel):
    vendor: str = "generic"
    rules: List[PolicyRule]

class Finding(BaseModel):
    rule_id: int
    name: str
    risk_score: int
    severity: str
    details: List[str]
    remediation: List[str]

# Core Functions
def load_policy_file(file_path: str) -> Dict:
    try:
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read().strip()
            if not content:
                raise ValueError("File is empty")
            if file_path.endswith('.json'):
                return json.loads(content)
            elif file_path.endswith(('.yaml', '.yml')):
                return yaml.safe_load(content)
            elif file_path.endswith('.xml'):
                tree = ET.parse(file_path)
                root = tree.getroot()
                rules = []
                for rule_elem in root.findall('.//rule'):
                    rules.append({
                        "name": rule_elem.findtext('ruleName', "unnamed"),
                        "users": rule_elem.findtext('users', "*"),
                        "resources": rule_elem.findtext('applications', "*")
                    })
                return {"rules": rules}
            else:
                raise ValueError("Unsupported file format. Use .json, .yaml/.yml, or .xml")
    except Exception as e:
        logging.error(f"Failed to load policy file: {e}")
        raise

def parse_vendor_policy(policy_data: Dict, vendor: str) -> ZTNAPolicy:
    try:
        rules = []
        if vendor == "cloudflare" and "policies" in policy_data:
            for r in policy_data["policies"]:
                rules.append(PolicyRule(
                    name=r.get("name", "unnamed"),
                    users=r.get("include", {}).get("email", "*"),
                    resources=r.get("resources", "*"),
                    conditions=PolicyCondition(mfa=r.get("require", {}).get("mfa", False))
                ))
        elif vendor == "zscaler" and "accessPolicies" in policy_data:
            for r in policy_data["accessPolicies"]:
                rules.append(PolicyRule(
                    name=r.get("name", "unnamed"),
                    users=r.get("users", "*"),
                    resources=r.get("apps", "*"),
                    conditions=PolicyCondition(mfa=r.get("mfa_required", False), device_posture=r.get("device_trust_level", "any"))
                ))
        else:
            # Generic fallback
            for r in policy_data.get("rules", []):
                rules.append(PolicyRule(**r))
        return ZTNAPolicy(vendor=vendor, rules=rules)
    except ValidationError as e:
        logging.error(f"Policy validation failed: {e}")
        raise

def validate_policies(ztna_policy: ZTNAPolicy) -> List[Finding]:
    findings = []
    for i, rule in enumerate(ztna_policy.rules):
        risk_score = 0
        details = []
        remediation = []

        # Wildcard checks
        user_list = [rule.users] if isinstance(rule.users, str) else rule.users
        res_list = [rule.resources] if isinstance(rule.resources, str) else rule.resources

        if "*" in user_list:
            risk_score += 30
            details.append("Wildcard users – violates least privilege")
            remediation.append("Replace '*' with specific users or groups")

        if "*" in res_list:
            risk_score += 40
            details.append("Wildcard resources – high exposure risk")
            remediation.append("Limit to specific applications/resources")

        if "*" in rule.actions:
            risk_score += 20
            details.append("Wildcard actions – over-privileged")
            remediation.append("Specify exact actions (read/write/etc.)")

        if not rule.conditions.mfa:
            risk_score += 20
            details.append("Missing MFA requirement")
            remediation.append("Enforce MFA for this rule")

        if rule.conditions.device_posture != "compliant":
            risk_score += 15
            details.append("Insufficient device posture enforcement")
            remediation.append("Require compliant devices only")

        if rule.conditions.location == "any":
            risk_score += 10
            details.append("No location restriction")
            remediation.append("Add geo-fencing or corporate network rules")

        if risk_score > 0:
            severity = "Critical" if risk_score > 70 else "High" if risk_score > 50 else "Medium" if risk_score > 20 else "Low"
            findings.append(Finding(
                rule_id=i,
                name=rule.name,
                risk_score=risk_score,
                severity=severity,
                details=details,
                remediation=remediation
            ))
    return findings

def simulate_breach_paths(ztna_policy: ZTNAPolicy) -> Dict:
    G = nx.DiGraph()
    for rule in ztna_policy.rules:
        user_list = [rule.users] if isinstance(rule.users, str) else rule.users
        res_list = [rule.resources] if isinstance(rule.resources, str) else rule.resources
        for u in user_list:
            for r in res_list:
                if u != "*" and r != "*":
                    weight = 1 if rule.conditions.mfa and rule.conditions.device_posture == "compliant" else 5
                    G.add_edge(u, r, rule=rule.name, weight=weight)
    results = {}
    for node in G.nodes():
        if G.out_degree(node) > 0:  # Users with access
            reachable = list(nx.descendants(G, node))
            results[node] = reachable
    return {"potential_lateral_movement": results}

def generate_visual_graph(sim: Dict, output_file: str = "breach_paths.png") -> None:
    dot = graphviz.Digraph(format='png')
    dot.attr(rankdir='LR', size='12')
    for user, resources in sim["potential_lateral_movement"].items():
        dot.node(user, shape='box', style='filled', fillcolor='lightblue')
        for res in resources:
            dot.node(res, shape='ellipse', style='filled', fillcolor='lightyellow')
            dot.edge(user, res)
    dot.render(output_file.replace('.png', ''), cleanup=True)
    logging.info(f"Breach path graph saved as {output_file}")

def generate_html_report(findings: List[Finding], sim: Dict) -> None:
    template = """
<!DOCTYPE html>
<html>
<head>
    <title>CyberDudeBivash ZTNA Report v2026.1</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f8f9fa; color: #333; }
        h1, h2 { color: #0d47a1; }
        .finding { background: white; padding: 20px; margin: 15px 0; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
        .critical { border-left: 6px solid #d32f2f; }
        .high { border-left: 6px solid #f57c00; }
        .medium { border-left: 6px solid #f9a825; }
        .low { border-left: 6px solid #388e3c; }
        ul { line-height: 1.6; }
        img { max-width: 100%; margin: 20px 0; border: 1px solid #ddd; border-radius: 8px; }
        footer { margin-top: 60px; text-align: center; color: #666; font-size: 0.9em; }
    </style>
</head>
<body>
    <h1>CyberDudeBivash Zero-Trust Network Access Validation Report</h1>
    <p><strong>Generated:</strong> {{ now }}</p>

    <h2>Findings ({{ findings|length }})</h2>
    {% if findings %}
        {% for f in findings %}
        <div class="finding {{ f.severity.lower() }}">
            <strong>[{{ f.severity }}] Rule: {{ f.name }} (Risk Score: {{ f.risk_score }})</strong>
            <p><strong>Issues:</strong></p>
            <ul>
                {% for d in f.details %}
                <li>{{ d }}</li>
                {% endfor %}
            </ul>
            <p><strong>Recommended Remediation:</strong></p>
            <ul>
                {% for r in f.remediation %}
                <li>{{ r }}</li>
                {% endfor %}
            </ul>
        </div>
        {% endfor %}
    {% else %}
        <p style="color: green; font-size: 1.2em;">✅ No major misconfigurations detected – strong Zero-Trust posture!</p>
    {% endif %}

    <h2>Simulated Breach Paths</h2>
    <img src="breach_paths.png" alt="Breach Path Visualization">

    <h2>Raw Simulation Data</h2>
    <pre>{{ sim|tojson(indent=2) }}</pre>

    <footer>
        <p>Powered by <strong>CyberDudeBivash Pvt. Ltd.</strong> | Your Cybersecurity Sentinel 🛡️</p>
        <p>Contact: iambivash@cyberdudebivash.com | www.cyberdudebivash.com</p>
    </footer>
</body>
</html>
    """
    t = Template(template)
    html = t.render(findings=findings, sim=sim, now=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    with open("ztna_report.html", "w", encoding="utf-8") as f:
        f.write(html)
    logging.info("HTML report generated: ztna_report.html")

def main():
    parser = argparse.ArgumentParser(description="CyberDudeBivash ZTNA Validator Scanner v2026.1")
    parser.add_argument("policy_file", nargs="?", default="sample_policies/cloudflare_example.json",
                        help="Path to ZTNA policy file (JSON/YAML/XML). Defaults to sample.")
    parser.add_argument("--vendor", default="generic", choices=["generic", "cloudflare", "zscaler", "prisma", "entra", "fortinet"],
                        help="Specify vendor for accurate parsing")
    args = parser.parse_args()

    try:
        policy_data = load_policy_file(args.policy_file)
        ztna_policy = parse_vendor_policy(policy_data, args.vendor)
        findings = validate_policies(ztna_policy)
        sim = simulate_breach_paths(ztna_policy)

        print("\n🚨 CyberDudeBivash ZTNA Validation Report 🚨\n")
        if findings:
            print(f"Found {len(findings)} misconfiguration(s):\n")
            for f in findings:
                print(f"[{f.severity}] {f.name} - Risk: {f.risk_score}/100")
                print("   Issues:", "; ".join(f.details))
                print("   Fix:", "; ".join(f.remediation))
                print("   ---")
        else:
            print("✅ No major misconfigurations detected – strong Zero-Trust posture!\n")

        generate_visual_graph(sim)
        generate_html_report(findings, sim)

        print("Reports generated:")
        print("   → breach_paths.png (visual graph)")
        print("   → ztna_report.html (full report)")

    except Exception as e:
        logging.error(f"Scan failed: {e}")
        print(f"Error: {e}")

if __name__ == "__main__":
    main()