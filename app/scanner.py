import requests
import logging
from openapi_spec_validator import validate_spec
from typing import Tuple, List, Dict
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor
import time

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@lru_cache(maxsize=100)
def validate_spec_cached(spec: Dict) -> bool:
    """Cache validation results to avoid re-validating the same spec"""
    try:
        validate_spec(spec)
        return True
    except Exception as e:
        logger.error(f"Invalid Swagger Spec: {e}")
        return False

def fetch_swagger_spec(url: str, timeout: int = 5) -> Dict:
    """Fetch swagger spec with timeout and retries"""
    retries = 3
    for attempt in range(retries):
        try:
            response = requests.get(url, timeout=timeout)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            if attempt == retries - 1:
                logger.error(f"Failed to fetch swagger spec: {e}")
                return {}
            time.sleep(1)  # Wait before retrying

def analyze_request_parameters(parameters: List[Dict]) -> Dict:
    """Analyze request parameters for potential security issues"""
    analysis = {
        "sensitive_params": [],
        "file_upload_params": [],
        "enum_params": [],
        "pattern_params": []
    }
    
    sensitive_keywords = ["password", "token", "secret", "key", "auth", "credit", "ssn", "social"]
    
    for param in parameters:
        param_name = param.get("name", "").lower()
        param_type = param.get("type", "")
        
        # Check for sensitive parameters
        if any(keyword in param_name for keyword in sensitive_keywords):
            analysis["sensitive_params"].append({
                "name": param.get("name"),
                "in": param.get("in"),
                "required": param.get("required", False)
            })
            
        # Check for file uploads
        if param_type == "file" or param.get("format") == "binary":
            analysis["file_upload_params"].append({
                "name": param.get("name"),
                "in": param.get("in")
            })
            
        # Track enum parameters
        if "enum" in param:
            analysis["enum_params"].append({
                "name": param.get("name"),
                "values": param.get("enum")
            })
            
        # Track pattern parameters
        if "pattern" in param:
            analysis["pattern_params"].append({
                "name": param.get("name"),
                "pattern": param.get("pattern")
            })
            
    return analysis

def extract_endpoints_from_swagger(swagger_url: str) -> Tuple[Dict, str]:
    """Extract detailed API information from swagger spec with comprehensive security analysis"""
    try:
        spec = fetch_swagger_spec(swagger_url)
        if not spec:
            logger.error("Failed to fetch swagger spec")
            return {
                "endpoints": [], 
                "api_info": {
                    "title": "API Analysis Failed",
                    "version": "Unknown",
                    "description": "Unable to fetch API specification",
                    "contact": {},
                    "license": {}
                }, 
                "security_schemes": [], 
                "data_types": [],
                "endpoint_stats": {
                    "total": 0,
                    "secured": 0,
                    "deprecated": 0,
                    "by_method": {}
                },
                "security_analysis": {
                    "authentication": {"required": False, "schemes": []},
                    "authorization": {"required": False, "schemes": []},
                    "rate_limiting": {"present": False, "endpoints": []},
                    "input_validation": {"endpoints": []},
                    "sensitive_data": {"endpoints": []}
                }
            }, ""

        # Debug logging
        logger.info(f"Received spec with keys: {list(spec.keys())}")
        
        api_analysis = {
            "endpoints": [],
            "api_info": {
                "title": spec.get("info", {}).get("title", ""),
                "version": spec.get("info", {}).get("version", ""),
                "description": spec.get("info", {}).get("description", ""),
                "contact": spec.get("info", {}).get("contact", {}),
                "license": spec.get("info", {}).get("license", {})
            },
            "security_schemes": [],
            "data_types": [],
            "deprecation_info": [],
            "rate_limits": [],
            "parameters": [],
            "response_types": set(),
            "endpoint_stats": {
                "total": 0,
                "by_method": {},
                "secured": 0,
                "deprecated": 0
            }
        }
        
        # Extract base URL first
        base_url = ""
        # Extract base URL first
        base_url = ""
        if "servers" in spec:  # OpenAPI 3.x
            servers = spec.get("servers", [])
            if servers and isinstance(servers, list):
                base_url = servers[0].get("url", "")
                logger.info(f"Found OpenAPI 3.x base URL: {base_url}")
        elif "host" in spec:  # Swagger 2.0
            scheme = spec.get("schemes", ["https"])[0]
            base_path = spec.get("basePath", "")
            host = spec.get("host")
            if host:
                base_url = f"{scheme}://{host}{base_path}"
                logger.info(f"Found Swagger 2.0 base URL: {base_url}")
        
        if not base_url:
            logger.warning("Could not extract base URL from the spec")

        # Extract endpoints
        endpoints = []
        valid_methods = {'get', 'post', 'put', 'delete', 'patch', 'head', 'options'}
        
        paths = spec.get("paths", {})
        if not paths:
            logger.error("No paths found in the specification")
            return [], base_url

        # Extract security schemes
        if "securityDefinitions" in spec:  # Swagger 2.0
            security_defs = spec["securityDefinitions"]
        elif "components" in spec and "securitySchemes" in spec["components"]:  # OpenAPI 3.0
            security_defs = spec["components"]["securitySchemes"]
        else:
            security_defs = {}

        api_analysis["security_schemes"] = [{
            "name": name,
            "type": details.get("type", ""),
            "description": details.get("description", ""),
            "location": details.get("in", "")
        } for name, details in security_defs.items()]

        # Extract data types/schemas
        schemas = {}
        if "definitions" in spec:  # Swagger 2.0
            schemas = spec["definitions"]
        elif "components" in spec and "schemas" in spec["components"]:  # OpenAPI 3.0
            schemas = spec["components"]["schemas"]

        api_analysis["data_types"] = [{
            "name": name,
            "properties": details.get("properties", {}),
            "required": details.get("required", []),
            "type": details.get("type", "")
        } for name, details in schemas.items()]

        # Analyze endpoints
        for path, path_info in paths.items():
            if not isinstance(path_info, dict):
                logger.warning(f"Invalid path info for {path}")
                continue
                
            for method, endpoint_info in path_info.items():
                if method.lower() not in valid_methods:
                    continue

                # Update method stats
                api_analysis["endpoint_stats"]["total"] += 1
                api_analysis["endpoint_stats"]["by_method"][method.upper()] = \
                    api_analysis["endpoint_stats"]["by_method"].get(method.upper(), 0) + 1

                endpoint_data = {
                    "path": path,
                    "method": method.upper(),
                    "summary": endpoint_info.get("summary", ""),
                    "description": endpoint_info.get("description", ""),
                    "parameters": endpoint_info.get("parameters", []),
                    "responses": endpoint_info.get("responses", {}),
                    "tags": endpoint_info.get("tags", []),
                    "deprecated": endpoint_info.get("deprecated", False),
                    "security": endpoint_info.get("security", [])
                }

                # Track response types
                for response in endpoint_info.get("responses", {}).values():
                    if "schema" in response:
                        api_analysis["response_types"].add(
                            str(response["schema"].get("type", "unknown"))
                        )

                # Track security
                if endpoint_info.get("security", []):
                    api_analysis["endpoint_stats"]["secured"] += 1

                # Track deprecation
                if endpoint_info.get("deprecated", False):
                    api_analysis["endpoint_stats"]["deprecated"] += 1
                    api_analysis["deprecation_info"].append({
                        "path": path,
                        "method": method.upper()
                    })

                # Extract rate limiting info from parameters or headers
                rate_limit_headers = [
                    param for param in endpoint_info.get("parameters", [])
                    if param.get("name", "").lower() in ["rate-limit", "x-rate-limit"]
                ]
                if rate_limit_headers:
                    api_analysis["rate_limits"].append({
                        "path": path,
                        "method": method.upper(),
                        "limits": rate_limit_headers
                    })

                api_analysis["endpoints"].append(endpoint_data)
                logger.info(f"Found endpoint: {method.upper()} {path}")

        # Convert response_types set to list for JSON serialization
        api_analysis["response_types"] = list(api_analysis["response_types"])
                    
        if not api_analysis["endpoints"]:
            logger.warning("No endpoints found in the specification")
            
        logger.info(f"Successfully extracted {len(api_analysis['endpoints'])} endpoints")
        return api_analysis, base_url
        
    except Exception as e:
        logger.error(f"Error extracting endpoints: {e}")
        return {
            "endpoints": [], 
            "api_info": {}, 
            "security_schemes": [], 
            "data_types": [],
            "security_analysis": {
                "authentication": {"required": False, "schemes": []},
                "authorization": {"required": False, "schemes": []},
                "rate_limiting": {"present": False, "endpoints": []},
                "input_validation": {"endpoints": []},
                "sensitive_data": {"endpoints": []}
            },
            "endpoint_stats": {
                "total": 0,
                "by_method": {},
                "secured": 0,
                "deprecated": 0
            },
            "response_types": []
        }, ""
