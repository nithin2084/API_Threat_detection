import re
import json
from typing import Dict, List, Any
import logging

logger = logging.getLogger(__name__)

class ResponseAnalyzer:
    # Patterns for sensitive data
    SENSITIVE_PATTERNS = {
        "password": r"password[\"\']?\s*:[\"\']?[^\"\',\s]+",
        "api_key": r"api[_-]?key[\"\']?\s*:[\"\']?[^\"\',\s]+",
        "token": r"token[\"\']?\s*:[\"\']?[^\"\',\s]+",
        "secret": r"secret[\"\']?\s*:[\"\']?[^\"\',\s]+",
        "private_key": r"private[_-]?key[\"\']?\s*:[\"\']?[^\"\',\s]+",
        "credit_card": r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b",
        "ssn": r"\b\d{3}[-]?\d{2}[-]?\d{4}\b",
        "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"
    }

    # Error patterns that might indicate vulnerabilities
    ERROR_PATTERNS = {
        "sql_error": r"(SQL|MySQL|PostgreSQL|ORA-\d{5}|syntax error)",
        "stack_trace": r"(stack trace:|at .+\(.+\)|\.java:\d+|\.py:\d+)",
        "debug_info": r"(DEBUG|TRACE|development|staging)",
        "internal_path": r"(/var/|/usr/|/home/|C:\\|D:\\)",
        "framework_error": r"(Exception|Error|Warning|Notice):\s"
    }

    @staticmethod
    def analyze_response(response: Dict) -> Dict:
        """Analyze response for security issues and sensitive data"""
        analysis = {
            "sensitive_data": [],
            "security_issues": [],
            "performance_metrics": {},
            "response_headers": {},
            "content_analysis": {}
        }

        # Analyze headers
        if "headers" in response:
            analysis["response_headers"] = ResponseAnalyzer.analyze_headers(response["headers"])

        # Analyze body
        if "body" in response:
            body_content = response["body"]
            if isinstance(body_content, (dict, list)):
                body_content = json.dumps(body_content)
            
            # Check for sensitive data
            for data_type, pattern in ResponseAnalyzer.SENSITIVE_PATTERNS.items():
                matches = re.finditer(pattern, str(body_content), re.IGNORECASE)
                for match in matches:
                    analysis["sensitive_data"].append({
                        "type": data_type,
                        "location": "response_body",
                        "excerpt": match.group()[:50] + "..."
                    })

            # Check for error messages
            for error_type, pattern in ResponseAnalyzer.ERROR_PATTERNS.items():
                matches = re.finditer(pattern, str(body_content), re.IGNORECASE)
                for match in matches:
                    analysis["security_issues"].append({
                        "type": error_type,
                        "location": "response_body",
                        "excerpt": match.group()[:50] + "..."
                    })

        # Analyze status code
        if "status_code" in response:
            status_code = response["status_code"]
            if status_code >= 500:
                analysis["security_issues"].append({
                    "type": "server_error",
                    "status_code": status_code,
                    "description": "Server error might expose internal details"
                })

        # Performance metrics
        if "response_time" in response:
            analysis["performance_metrics"] = {
                "response_time": response["response_time"],
                "size": len(str(response.get("body", ""))),
                "is_compressed": "content-encoding" in response.get("headers", {}).lower()
            }

        return analysis

    @staticmethod
    def analyze_headers(headers: Dict) -> Dict:
        """Analyze response headers for security issues"""
        analysis = {
            "missing_security_headers": [],
            "weak_security_headers": [],
            "information_disclosure": [],
            "cors_analysis": {},
            "transport_security": {"secure": False, "issues": []}
        }

        # Required security headers with validation patterns
        security_headers = {
            "Strict-Transport-Security": {
                "pattern": r"max-age=\d+",
                "required": True,
                "recommendation": "Set max-age to at least 31536000 (1 year)"
            },
            "X-Content-Type-Options": {
                "pattern": "^nosniff$",
                "required": True,
                "recommendation": "Set to 'nosniff' to prevent MIME type sniffing"
            },
            "X-Frame-Options": {
                "pattern": "^(DENY|SAMEORIGIN)$",
                "required": True,
                "recommendation": "Set to DENY or SAMEORIGIN to prevent clickjacking"
            },
            "Content-Security-Policy": {
                "pattern": r".+",
                "required": True,
                "recommendation": "Implement a strict CSP policy"
            },
            "X-XSS-Protection": {
                "pattern": r"^1(;\s*mode=block)?$",
                "required": True,
                "recommendation": "Set to '1; mode=block'"
            },
            "Referrer-Policy": {
                "pattern": r"^(no-referrer|same-origin|strict-origin)$",
                "required": False,
                "recommendation": "Set to 'strict-origin' or 'no-referrer'"
            },
            "Permissions-Policy": {
                "pattern": r".+",
                "required": False,
                "recommendation": "Implement restrictive permissions policy"
            }
        }

        # Check for missing security headers
        for header in security_headers:
            if header not in headers:
                analysis["missing_security_headers"].append(header)
            else:
                pattern = security_headers[header]
                if not re.match(pattern, headers[header]):
                    analysis["weak_security_headers"].append({
                        "header": header,
                        "value": headers[header],
                        "expected_pattern": pattern
                    })

        # Check for information disclosure
        info_disclosure_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Runtime"]
        for header in info_disclosure_headers:
            if header in headers:
                analysis["information_disclosure"].append({
                    "header": header,
                    "value": headers[header]
                })

        return analysis
