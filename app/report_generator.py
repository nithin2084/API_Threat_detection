from typing import Dict, List
import json
from datetime import datetime
import logging

logger = logging.getLogger(__name__)

class SecurityReportGenerator:
    SEVERITY_LEVELS = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "info": 1
    }

    @staticmethod
    def generate_vulnerability_report(findings: Dict) -> Dict:
        """Generate a comprehensive security report from findings"""
        report = {
            "timestamp": datetime.utcnow().isoformat(),
            "summary": {
                "total_endpoints_tested": 0,
                "vulnerable_endpoints": 0,
                "total_issues": 0,
                "risk_score": 0,
                "severity_distribution": {
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "info": 0
                }
            },
            "vulnerabilities": [],
            "security_headers": {},
            "sensitive_data_exposure": [],
            "authentication_issues": [],
            "recommendations": []
        }

        # Process endpoint findings
        if "endpoints" in findings:
            report["summary"]["total_endpoints_tested"] = len(findings["endpoints"])
            
            for endpoint in findings["endpoints"]:
                if endpoint.get("vulnerabilities"):
                    report["summary"]["vulnerable_endpoints"] += 1
                    report["vulnerabilities"].extend(endpoint["vulnerabilities"])

        # Process security headers
        if "security_headers" in findings:
            report["security_headers"] = findings["security_headers"]
            
            # Add recommendations for missing security headers
            for header in findings["security_headers"].get("missing", []):
                report["recommendations"].append({
                    "type": "security_header",
                    "severity": "medium",
                    "description": f"Implement {header} security header",
                    "mitigation": f"Add {header} header with appropriate values"
                })

        # Process sensitive data exposure
        if "sensitive_data" in findings:
            report["sensitive_data_exposure"] = findings["sensitive_data"]
            
            for item in findings["sensitive_data"]:
                report["recommendations"].append({
                    "type": "sensitive_data",
                    "severity": "high",
                    "description": f"Sensitive data exposure: {item['type']}",
                    "mitigation": "Ensure sensitive data is not exposed in responses"
                })

        # Process authentication issues
        if "authentication" in findings:
            report["authentication_issues"] = findings["authentication"]
            
            for issue in findings["authentication"]:
                report["recommendations"].append({
                    "type": "authentication",
                    "severity": "critical",
                    "description": f"Authentication issue: {issue['type']}",
                    "mitigation": issue.get("mitigation", "Review authentication mechanism")
                })

        # Calculate risk score and severity distribution
        total_severity = 0
        for vuln in report["vulnerabilities"]:
            severity = vuln.get("severity", "low").lower()
            report["summary"]["severity_distribution"][severity] += 1
            total_severity += SecurityReportGenerator.SEVERITY_LEVELS.get(severity, 1)
            report["summary"]["total_issues"] += 1

        if report["summary"]["total_issues"] > 0:
            report["summary"]["risk_score"] = round(
                (total_severity / report["summary"]["total_issues"]) * 10, 2
            )

        return report

    @staticmethod
    def generate_recommendations(report: Dict) -> List[Dict]:
        """Generate specific recommendations based on findings"""
        recommendations = []

        # High-risk recommendations first
        if report["summary"]["severity_distribution"]["critical"] > 0:
            recommendations.append({
                "priority": "immediate",
                "title": "Critical Vulnerabilities Detected",
                "description": "Address critical security issues immediately",
                "affected_components": [
                    vuln["location"] for vuln in report["vulnerabilities"]
                    if vuln.get("severity") == "critical"
                ]
            })

        # Authentication recommendations
        if report["authentication_issues"]:
            recommendations.append({
                "priority": "high",
                "title": "Authentication Security Improvements",
                "description": "Enhance authentication mechanisms",
                "steps": [
                    "Implement multi-factor authentication",
                    "Use secure session management",
                    "Implement proper password policies"
                ]
            })

        # Security header recommendations
        if report["security_headers"].get("missing"):
            recommendations.append({
                "priority": "medium",
                "title": "Security Headers Implementation",
                "description": "Implement missing security headers",
                "headers": report["security_headers"]["missing"]
            })

        return recommendations

    @staticmethod
    def generate_summary_report(report: Dict) -> str:
        """Generate a human-readable summary report"""
        summary = [
            "API Security Analysis Summary",
            "=" * 30,
            f"Scan Date: {report['timestamp']}",
            f"Risk Score: {report['summary']['risk_score']}/10",
            "\nVulnerability Distribution:",
            "-" * 25
        ]

        for severity, count in report["summary"]["severity_distribution"].items():
            if count > 0:
                summary.append(f"{severity.title()}: {count}")

        if report["recommendations"]:
            summary.extend([
                "\nKey Recommendations:",
                "-" * 20
            ])
            for rec in report["recommendations"]:
                summary.append(f"- {rec['description']}")

        return "\n".join(summary)
