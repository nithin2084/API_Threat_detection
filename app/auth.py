import requests
import jwt
from datetime import datetime, timedelta
from ratelimit import limits, sleep_and_retry
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import logging
import base64

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Rate limiting decorator: 30 requests per minute
@sleep_and_retry
@limits(calls=30, period=60)
def make_request(url: str, headers: dict) -> requests.Response:
    return requests.get(url, headers=headers)

def validate_token(token: str) -> dict:
    try:
        # Decode token without verification first to check claims
        unverified_payload = jwt.decode(token, options={"verify_signature": False})
        
        # Check token expiration
        exp = unverified_payload.get('exp')
        if not exp:
            return {"valid": False, "reason": "Token has no expiration claim"}
        
        if datetime.fromtimestamp(exp) < datetime.utcnow():
            return {"valid": False, "reason": "Token has expired"}
            
        return {"valid": True, "payload": unverified_payload}
    except jwt.InvalidTokenError as e:
        return {"valid": False, "reason": str(e)}

def test_auth(base_url: str, token: str) -> dict:
    headers = {"Authorization": f"Bearer {token}"}
    result = {"timestamp": datetime.utcnow().isoformat()}

    try:
        # Validate token structure and expiration
        token_validation = validate_token(token)
        if not token_validation["valid"]:
            logger.warning(f"Invalid token: {token_validation['reason']}")
            result.update({
                "valid_token": False,
                "error": token_validation["reason"]
            })
            return result

        # Make rate-limited request
        response = make_request(f"{base_url}/user", headers=headers)
        status = response.status_code
        result.update({
            "status_code": status,
            "valid_token": status == 200
        })
        
        if status != 200:
            logger.warning(f"Authentication failed with status code: {status}")
        
    except Exception as e:
        logger.error(f"Authentication error: {str(e)}")
        result.update({
            "error": str(e),
            "valid_token": False
        })

    # Security Tests
    try:
        # 1. JWT tampering test
        decoded = jwt.decode(token, options={"verify_signature": False})
        decoded["admin"] = True
        forged_token = jwt.encode(decoded, "secret", algorithm="HS256")
        
        headers = {"Authorization": f"Bearer {forged_token}"}
        resp = make_request(f"{base_url}/user", headers=headers)
        result["security_tests"] = {
            "jwt_tampering": {
                "status_code": resp.status_code,
                "vulnerable": resp.status_code == 200
            }
        }
        
        if resp.status_code == 200:
            logger.critical("SECURITY ALERT: JWT tampering successful!")
            
        # 2. Test for token signature algorithm
        token_header = jwt.get_unverified_header(token)
        if token_header.get('alg') == 'none':
            result["security_tests"]["algorithm"] = {
                "status": "vulnerable",
                "reason": "Token uses 'none' algorithm"
            }
            logger.warning("Token uses insecure 'none' algorithm")
            
        # 3. Check for sensitive information in token
        sensitive_fields = ['password', 'secret', 'ssn', 'credit_card']
        exposed_fields = [field for field in sensitive_fields if field in str(decoded).lower()]
        if exposed_fields:
            result["security_tests"]["sensitive_data"] = {
                "status": "vulnerable",
                "exposed_fields": exposed_fields
            }
            logger.warning(f"Token contains sensitive information: {exposed_fields}")
            
    except Exception as e:
        logger.error(f"Security test error: {str(e)}")
        result["security_test_error"] = str(e)

    return result
