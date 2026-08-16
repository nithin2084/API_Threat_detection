import re
from typing import Dict, List, Any
import logging

logger = logging.getLogger(__name__)

class InputValidator:
    # Common vulnerability patterns
    SQL_INJECTION_PATTERNS = [
        r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER)\b.*\b(FROM|INTO|TABLE)\b)",
        r"(--.*$)",
        r"(;\s*$)",
        r"(/\*.*\*/)"
    ]
    
    XSS_PATTERNS = [
        r"(<script[^>]*>.*</script\s*>)",
        r"(javascript:.*\(.*\))",
        r"(onload=.*\(.*\))",
        r"(onerror=.*\(.*\))"
    ]
    
    NOSQL_INJECTION_PATTERNS = [
        r'(\{.*\$ne:.*\})',
        r'(\{.*\$gt:.*\})',
        r'(\{.*\$lt:.*\})',
        r'(\{.*\$where:.*\})'
    ]
    
    PATH_TRAVERSAL_PATTERNS = [
        r'(\.\./)',
        r'(\.\.\\)',
        r'(%2e%2e%2f)',
        r'(%252e%252e%252f)'
    ]

    @staticmethod
    def validate_parameter(param_name: str, param_value: Any, param_type: str) -> Dict:
        """Validate a single parameter for security issues"""
        issues = []

        # Type validation
        if param_type == "string" and not isinstance(param_value, str):
            issues.append({"type": "Type Mismatch", "expected": "string"})
        elif param_type == "number" and not isinstance(param_value, (int, float)):
            issues.append({"type": "Type Mismatch", "expected": "number"})

        # Length validation for strings
        if isinstance(param_value, str):
            if len(param_value) > 10000:  # Prevent DoS
                issues.append({"type": "Length Exceeded", "max_length": 10000})

            # Check for SQL Injection
            for pattern in InputValidator.SQL_INJECTION_PATTERNS:
                if re.search(pattern, param_value, re.IGNORECASE):
                    issues.append({"type": "SQL Injection Risk", "pattern": pattern})

            # Check for XSS
            for pattern in InputValidator.XSS_PATTERNS:
                if re.search(pattern, param_value, re.IGNORECASE):
                    issues.append({"type": "XSS Risk", "pattern": pattern})

            # Check for NoSQL Injection
            for pattern in InputValidator.NOSQL_INJECTION_PATTERNS:
                if re.search(pattern, param_value, re.IGNORECASE):
                    issues.append({"type": "NoSQL Injection Risk", "pattern": pattern})

            # Check for Path Traversal
            for pattern in InputValidator.PATH_TRAVERSAL_PATTERNS:
                if re.search(pattern, param_value, re.IGNORECASE):
                    issues.append({"type": "Path Traversal Risk", "pattern": pattern})

        return {
            "parameter": param_name,
            "value": param_value,
            "type": param_type,
            "issues": issues,
            "is_valid": len(issues) == 0
        }

    @staticmethod
    def validate_request_body(body: Dict, schema: Dict) -> Dict:
        """Validate request body against schema"""
        issues = []
        required_fields = schema.get("required", [])
        properties = schema.get("properties", {})

        # Check required fields
        for field in required_fields:
            if field not in body:
                issues.append({
                    "type": "Missing Required Field",
                    "field": field
                })

        # Validate each field
        for field_name, field_value in body.items():
            field_schema = properties.get(field_name, {})
            field_type = field_schema.get("type")
            
            validation_result = InputValidator.validate_parameter(
                field_name, field_value, field_type
            )
            if not validation_result["is_valid"]:
                issues.extend(validation_result["issues"])

        return {
            "is_valid": len(issues) == 0,
            "issues": issues
        }

    @staticmethod
    def validate_headers(headers: Dict) -> Dict:
        """Validate request headers for security issues"""
        issues = []
        required_headers = {
            "Content-Type": r"^[a-zA-Z0-9-]+/[a-zA-Z0-9-]+(?:\+[a-zA-Z0-9-]+)?$",
            "Accept": r"^[a-zA-Z0-9-]+/[a-zA-Z0-9-]+(?:\+[a-zA-Z0-9-]+)?$",
            "Authorization": r"^(Bearer|Basic|Digest)\s+[a-zA-Z0-9._~+/=-]+$"
        }

        for header, pattern in required_headers.items():
            if header in headers:
                if not re.match(pattern, headers[header]):
                    issues.append({
                        "type": "Invalid Header Format",
                        "header": header,
                        "value": headers[header]
                    })

        # Check for security headers
        security_headers = {
            "X-Frame-Options": ["DENY", "SAMEORIGIN"],
            "X-Content-Type-Options": ["nosniff"],
            "X-XSS-Protection": ["1", "1; mode=block"],
            "Strict-Transport-Security": [r"max-age=\d+"],
            "Content-Security-Policy": [r"[a-zA-Z0-9-]+"]
        }

        for header, allowed_values in security_headers.items():
            if header in headers:
                value = headers[header]
                if not any(re.match(pattern, value) for pattern in allowed_values):
                    issues.append({
                        "type": "Invalid Security Header",
                        "header": header,
                        "value": value
                    })

        return {
            "is_valid": len(issues) == 0,
            "issues": issues
        }
