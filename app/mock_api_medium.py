from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel
from typing import List, Optional
import time
import random
import uuid
from fastapi.openapi.utils import get_openapi

app = FastAPI(title="Mock API for Security Testing", version="1.0")

# Configuration models
class ConfigureRequest(BaseModel):
    n: int = 50
    auth_pct: int = 0
    slow_pct: int = 0
    sensitive_pct: int = 0
    methods: List[str] = ["GET", "POST"]
    base: str = "/api/v1"

# In-memory storage for endpoint metadata
class APIRegistry:
    def __init__(self):
        self.configured = False
        self.endpoints = []
        self.auth_token = "secrettoken123"
        self.config = {}
        self.session_id = str(uuid.uuid4())[:8]

registry = APIRegistry()

# Helper functions
def check_token(auth_header: Optional[str]):
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = auth_header.split(" ", 1)[1]
    if token != registry.auth_token:
        raise HTTPException(status_code=403, detail="Invalid token")

def should_trigger(percentage: int) -> bool:
    return random.random() * 100 < percentage

# ========================================
# VULNERABLE STATIC ENDPOINTS
# ========================================

@app.get("/.env")
async def get_env():
    return PlainTextResponse(
        "SECRET_KEY=super_secret_key_123\n"
        "DB_PASSWORD=admin123\n"
        "API_KEY=sk-1234567890abcdef\n"
        "JWT_SECRET=jwt_secret_key",
        status_code=200
    )

@app.get("/config.json")
async def get_config():
    return JSONResponse({
        "database": {"host": "prod-db.company.com","username": "admin","password": "P@ssw0rd123","port": 5432},
        "api_keys": {"stripe": "sk_live_1234567890","aws_access": "AKIA1234567890EXAMPLE"}
    })

@app.get("/admin/dashboard")
async def admin_dashboard():
    return {
        "dashboard": "admin",
        "total_users": random.randint(1000, 5000),
        "revenue": f"${random.randint(50000, 200000)}",
        "database_connections": random.randint(10, 100)
    }

@app.get("/admin/users")
async def admin_users():
    return {
        "users": [
            {"id": 1, "username": "admin", "role": "administrator", "api_key": "ak_1234567890"},
            {"id": 2, "username": "john", "role": "user", "email": "john@company.com"}
        ]
    }

@app.get("/debug")
async def debug_info():
    return {
        "debug": True,
        "environment": "production", 
        "database_url": "postgresql://admin:secret@prod-db:5432/main",
        "internal_services": ["http://billing.internal:8080"]
    }

@app.get("/secure/profile")
async def secure_profile(authorization: Optional[str] = Header(None)):
    check_token(authorization)
    return {
        "user_id": 12345,
        "username": "admin",
        "role": "administrator",
        "permissions": ["read", "write", "delete", "admin"]
    }

@app.get("/health")
async def health():
    return {"status": "healthy", "timestamp": time.time()}

# ========================================
# DYNAMIC ENDPOINT GENERATION
# ========================================

@app.post("/generate/{n}")
async def generate_endpoints(n: int):
    config = ConfigureRequest(
        n=min(n, 100),
        auth_pct=20,
        slow_pct=10,
        sensitive_pct=15,
        methods=["GET", "POST", "PUT"]
    )
    registry.endpoints.clear()
    registry.config = config.dict()
    
    for i in range(config.n):
        endpoint_meta = {
            "id": i,
            "path": f"{config.base}/{i}",
            "methods": config.methods,
            "sensitive": should_trigger(config.sensitive_pct),
            "requires_auth": should_trigger(config.auth_pct),
            "is_slow": should_trigger(config.slow_pct),
        }
        registry.endpoints.append(endpoint_meta)
    
    registry.configured = True
    return {"status": "generated", "endpoints_created": len(registry.endpoints), "sample": registry.endpoints[:3]}

# Dynamic endpoint handler
@app.api_route("/api/v1/{endpoint_id:int}", methods=["GET", "POST", "PUT"])
async def handle_dynamic_endpoint(request: Request, endpoint_id: int):
    endpoint = next((ep for ep in registry.endpoints if ep["id"] == endpoint_id), None)
    if not endpoint:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    
    if endpoint["requires_auth"]:
        auth_header = request.headers.get("authorization")
        try:
            check_token(auth_header)
        except HTTPException as ex:
            return JSONResponse({"error": ex.detail}, status_code=ex.status_code)
    
    if endpoint["is_slow"]:
        time.sleep(random.uniform(1, 3))
    
    response_data = {"endpoint_id": endpoint_id, "path": endpoint["path"], "method": request.method, "timestamp": time.time()}
    if endpoint["sensitive"]:
        response_data["admin_data"] = {"internal_id": f"INT_{random.randint(1000, 9999)}","database_info":"postgresql://admin:secret@db.internal:5432/prod"}
    
    return JSONResponse(response_data)

# ========================================
# OPENAPI SPECIFICATION (FIXED)
# ========================================

@app.get("/openapi.json", include_in_schema=False)
def custom_openapi():
    # always regenerate new random session + tokens
    registry.session_id = str(uuid.uuid4())[:8]
    registry.auth_token = "tok_" + uuid.uuid4().hex[:16]

    # standard fastapi schema
    openapi_schema = get_openapi(
        title=f"Mock API {registry.session_id}",
        version="1.0",
        description="Dynamic Swagger mock API for security testing",
        routes=app.routes,
    )

    # inject random API keys into components
    openapi_schema.setdefault("components", {}).setdefault("securitySchemes", {})
    openapi_schema["components"]["securitySchemes"]["ApiKeyAuth"] = {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-KEY"
    }

    # attach a random key to paths
    for path, methods in openapi_schema.get("paths", {}).items():
        for method, meta in methods.items():
            if random.choice([True, False]):  # randomize security
                meta.setdefault("security", []).append({"ApiKeyAuth": []})
            # randomize example responses
            meta.setdefault("responses", {})
            meta["responses"]["200"] = {
                "description": "Success",
                "content": {
                    "application/json": {
                        "example": {
                            "id": random.randint(1000, 9999),
                            "api_key": "ak_" + uuid.uuid4().hex[:12],
                            "token": registry.auth_token,
                            "session": registry.session_id,
                            "timestamp": time.time()
                        }
                    }
                }
            }

    return openapi_schema

# override default openapi generator
app.openapi = custom_openapi
# Root endpoint
@app.get("/")
async def root():
    return {
        "mock_api": "Security Testing Mock API",
        "version": "1.0",
        "session": registry.session_id,
        "endpoints_configured": len(registry.endpoints),
        "openapi_spec": "/openapi.json",
        "test_token": "Bearer secrettoken123",
        "vulnerable_endpoints": ["/.env", "/config.json", "/admin/dashboard", "/debug"]
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
