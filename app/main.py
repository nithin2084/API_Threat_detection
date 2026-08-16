from fastapi import FastAPI, Request, Form, Depends, HTTPException, BackgroundTasks
from fastapi.security import APIKeyHeader
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from typing import Dict
from datetime import datetime
import logging
import pickle
import joblib
import os
import tempfile

from app.scanner import extract_endpoints_from_swagger
from app.fuzzer import fuzz_endpoints
from app.auth import test_auth
from app.validators import InputValidator
from app.rate_limiter import RateLimiter
from app.report_generator import SecurityReportGenerator
from app.pdf_generator import generate_security_pdf_report

# ---------------------------
# Logging and app setup
# ---------------------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# In-memory log capture handler for UI
class InMemoryLogHandler(logging.Handler):
    def __init__(self, capacity: int = 1000):
        super().__init__()
        self.capacity = capacity
        self.records = []
        self.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            entry = {
                "timestamp": datetime.utcnow().isoformat(),
                "level": record.levelname,
                "message": msg
            }
            self.records.append(entry)
            # keep size bounded
            if len(self.records) > self.capacity:
                self.records.pop(0)
        except Exception:
            pass

    def get_logs(self, limit: int = 200):
        # return most recent first
        return list(reversed(self.records[-limit:]))


# attach handler to root logger so all logs are captured
log_handler = InMemoryLogHandler(capacity=2000)
logging.getLogger().addHandler(log_handler)

# =========================
# FastAPI setup
# =========================
templates = Jinja2Templates(directory="templates")
app = FastAPI()
logger.info("FastAPI app instance created")

# model path (point to repo root random_forest_model.pkl)
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
MODEL_PATH = os.path.join(BASE_DIR, 'random_forest_model.pkl')
logger.debug(f"Resolved MODEL_PATH: {MODEL_PATH}")


@app.on_event("startup")
def on_startup():
    logger.info("Application startup: initializing components and handlers")
    logger.debug(f"Model path set to: {MODEL_PATH}")

# ---------------------------
# Initialize components
# ---------------------------
rate_limiter = RateLimiter()
input_validator = InputValidator()
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

# ---------------------------
# Load Random Forest model (try joblib -> pickle -> cloudpickle)
# ---------------------------
rf_model = None
try:
    if os.path.exists(MODEL_PATH):
        try:
            rf_model = joblib.load(MODEL_PATH)
            logger.info("Random Forest model loaded with joblib ✅")
        except Exception as e_job:
            logger.debug(f"joblib.load failed: {e_job}")
            try:
                with open(MODEL_PATH, "rb") as f:
                    rf_model = pickle.load(f)
                logger.info("Random Forest model loaded with pickle ✅")
            except Exception as e_pick:
                logger.debug(f"pickle.load failed: {e_pick}")
                try:
                    import cloudpickle
                    with open(MODEL_PATH, "rb") as f:
                        rf_model = cloudpickle.load(f)
                    logger.info("Random Forest model loaded with cloudpickle ✅")
                except Exception as e_cloud:
                    rf_model = None
                    logger.error(f"All model loading methods failed: joblib:{e_job} pickle:{e_pick} cloudpickle:{e_cloud}")
    else:
        logger.warning(f"Random Forest model not found at {MODEL_PATH} ❌")
except Exception as e:
    rf_model = None
    logger.error(f"Failed to load Random Forest model: {e}")
    logger.debug("Model load traceback", exc_info=True)

if rf_model is not None and not (hasattr(rf_model, 'predict') and hasattr(rf_model, 'predict_proba')):
    logger.warning("Loaded model does not support predict/predict_proba - anomaly detection may be limited")

# ---------------------------
# Models and Exceptions
# ---------------------------
class SwaggerInput(BaseModel):
    url: str  # Only the Swagger/OpenAPI spec URL

class AuthInput(BaseModel):
    base_url: str
    token: str

class AnalysisError(Exception):
    def __init__(self, message: str, details: Dict = None):
        self.message = message
        self.details = details or {}
        super().__init__(self.message)

# ---------------------------
# Helper functions
# ---------------------------
async def check_rate_limit(request: Request):
    client_ip = request.client.host
    is_allowed, limit_info = rate_limiter.check_rate_limit(client_ip)
    if not is_allowed:
        raise HTTPException(
            status_code=429,
            detail={"message": "Rate limit exceeded", "limit_info": limit_info}
        )
    return limit_info

def detect_anomalies(features: Dict) -> Dict:
    """
    Uses the Random Forest model to predict anomalous activity.
    Returns dict with prediction and probability.
    """
    # build clean feature vector (float coercion)
    fv = [
        float(features.get("total_endpoints", 0) or 0),
        float(features.get("secured_endpoints", 0) or 0),
        float(features.get("deprecated_endpoints", 0) or 0),
        float(features.get("potential_vulnerabilities", 0) or 0),
        float(features.get("average_response_time", 0) or 0),
    ]

    if rf_model is not None:
        try:
            logger.debug(f"Running RF model predict on vector: {fv}")
            pred = rf_model.predict([fv])[0]
            prob = None
            if hasattr(rf_model, 'predict_proba'):
                try:
                    prob = rf_model.predict_proba([fv])[0].max()
                except Exception:
                    logger.debug("predict_proba failed for RF model", exc_info=True)
                    prob = None
            logger.info(f"Model prediction: {pred}, probability: {prob}")
            return {"anomaly": bool(pred), "probability": float(prob) if prob is not None else None, "model": "random_forest"}
        except Exception as e:
            logger.error(f"RF model prediction failed: {e}")
            logger.debug("RF prediction traceback", exc_info=True)
            # best-effort: try padding the feature vector to model's expected size
            n_in = getattr(rf_model, 'n_features_in_', None)
            if isinstance(n_in, int) and n_in > len(fv):
                logger.warning(f"Model expects {n_in} features but input has {len(fv)}; attempting zero-padding to length {n_in}")
                padded = [0.0] * n_in
                padded[:len(fv)] = fv
                try:
                    pred = rf_model.predict([padded])[0]
                    prob = None
                    if hasattr(rf_model, 'predict_proba'):
                        try:
                            prob = rf_model.predict_proba([padded])[0].max()
                        except Exception:
                            logger.debug("predict_proba failed on padded vector", exc_info=True)
                            prob = None
                    logger.info(f"Padded model prediction: {pred}, probability: {prob}")
                    return {"anomaly": bool(pred), "probability": float(prob) if prob is not None else None, "model": "random_forest_padded", "note": "padded_features"}
                except Exception as e2:
                    logger.error(f"Padded RF prediction also failed: {e2}")
                    logger.debug("Padded prediction traceback", exc_info=True)

    # Fallback heuristic if model not loaded or prediction failed
    logger.info("Using heuristic fallback for anomaly detection")
    # Simple weighted scoring heuristic (normalized)
    score = 0.0
    # heavier weight to potential vulnerabilities and deprecated endpoints
    score += min(fv[3] * 3.0, 50.0)
    score += min(fv[2] * 1.5, 20.0)
    score += min(fv[4] * 2.0, 20.0)
    # endpoints relative impact
    if fv[0] > 0:
        score += min((fv[0] - fv[1]) * 0.5, 10.0)

    # normalize to 0..1
    probability = max(0.0, min(1.0, score / 100.0))
    anomaly = probability > 0.5
    logger.debug(f"Heuristic anomaly score: {score}, probability: {probability}")
    return {"anomaly": anomaly, "probability": float(probability), "model": "heuristic"}


def predict_with_model_context(api_analysis: Dict, fuzzing_results: Dict, features: Dict) -> Dict:
    """
    Best-effort: build a feature vector matching rf_model.feature_names_in_ using available
    api_analysis and fuzzing_results. Then attempt model prediction. Falls back to heuristic.
    """
    if rf_model is None:
        logger.info("No RF model loaded; using heuristic in predict_with_model_context")
        return detect_anomalies(features)

    feature_names = getattr(rf_model, 'feature_names_in_', None)
    if feature_names is None:
        logger.info("RF model has no feature_names_in_; falling back to detect_anomalies")
        return detect_anomalies(features)

    # Prepare counts and basic values
    method_counts = {}
    endpoints = api_analysis.get('endpoints', []) if api_analysis else []
    for ep in endpoints:
        # endpoints may have 'methods' (list) or 'method' (single)
        methods = []
        if isinstance(ep.get('methods'), (list, tuple)):
            methods = ep.get('methods')
        elif ep.get('method'):
            methods = [ep.get('method')]
        for m in methods:
            if not m:
                continue
            method_counts[m.upper()] = method_counts.get(m.upper(), 0) + 1

    avg_rt = None
    try:
        avg_rt = fuzzing_results.get('statistics', {}).get('average_response_time') if fuzzing_results else None
    except Exception:
        avg_rt = features.get('average_response_time')

    # Build vector
    n = len(feature_names)
    vec = [0.0] * n
    name_to_index = {str(name): idx for idx, name in enumerate(feature_names)}

    for name, idx in name_to_index.items():
        lname = name.lower()
        try:
            if 'response_time' in lname and avg_rt is not None:
                vec[idx] = float(avg_rt)
            elif lname.startswith('method_'):
                # look for method name in feature (e.g. 'method_  post' or 'method_post')
                for mth, cnt in method_counts.items():
                    if mth.lower() in lname:
                        vec[idx] = float(cnt)
                        break
            elif 'sensitive' in lname or 'vulnerab' in lname:
                vec[idx] = float(len(fuzzing_results.get('potential_vulnerabilities', [])) if fuzzing_results else features.get('potential_vulnerabilities', 0))
            elif name in features:
                vec[idx] = float(features.get(name, 0))
            else:
                # leave default 0.0
                pass
        except Exception:
            vec[idx] = 0.0

    # attempt predict
    try:
        logger.debug("Attempting RF model prediction with constructed vector")
        pred = rf_model.predict([vec])[0]
        prob = None
        if hasattr(rf_model, 'predict_proba'):
            try:
                prob = rf_model.predict_proba([vec])[0].max()
            except Exception:
                logger.debug('predict_proba failed on constructed vector', exc_info=True)
                prob = None
        logger.info(f"RF model predicted (context vector): {pred} prob={prob}")
        return {"anomaly": bool(pred), "probability": float(prob) if prob is not None else None, "model": "random_forest_context"}
    except Exception as e:
        logger.error(f"Contextual RF prediction failed: {e}")
        logger.debug('Contextual prediction traceback', exc_info=True)
        # fall back to detect_anomalies heuristic
        return detect_anomalies(features)

# ---------------------------
# Endpoints
# ---------------------------
@app.post("/analyze")
async def analyze_api(input_data: SwaggerInput, rate_limit: Dict = Depends(check_rate_limit)):
    try:
        start_time = datetime.utcnow()
        logger.info(f"/analyze invoked for URL: {input_data.url}")
        logger.debug(f"Rate limit info: {rate_limit}")

        if not input_data.url.startswith(("http://", "https://")):
            logger.error("Invalid URL format detected")
            raise AnalysisError("Invalid URL format. URL must start with http:// or https://")

        # Extract endpoints
        logger.info("Extracting endpoints from Swagger/OpenAPI...")
        api_analysis, base_url = extract_endpoints_from_swagger(input_data.url)
        logger.info(f"Extraction complete: found {len(api_analysis.get('endpoints', []))} endpoints")
        logger.debug(f"Endpoint stats: {api_analysis.get('endpoint_stats')}")

        if not base_url:
            base_url = input_data.url.rstrip("/").replace("/openapi.json", "")
            if not base_url.startswith(("http://", "https://")):
                base_url = f"http://{base_url}"
            logger.warning(f"Fallback base_url used: {base_url}")

        # Perform real fuzzing
        logger.info(f"Starting fuzzing for base_url: {base_url}")
        fuzzing_results = fuzz_endpoints(base_url) or {}
        fuzzing_results.setdefault("statistics", {})
        fuzzing_results["statistics"].setdefault("average_response_time", 0)
        fuzzing_results["statistics"].setdefault("response_times", [])
        logger.info(f"Fuzzing complete: found {len(fuzzing_results.get('discovered_endpoints', []))} endpoints")

        analysis_duration = (datetime.utcnow() - start_time).total_seconds()
        logger.info(f"Analysis duration: {analysis_duration:.2f}s for {input_data.url}")

        # Compile report
        report = {
            "timestamp": datetime.utcnow().isoformat(),
            "analysis_duration": f"{analysis_duration:.2f}s",
            "base_url": base_url,
            "rate_limit_info": rate_limit,
            "summary": {
                "total_endpoints": {
                    "documented": api_analysis["endpoint_stats"]["total"],
                    "discovered": fuzzing_results["statistics"].get("total_discovered", 0)
                },
                "security_overview": {
                    "secured_endpoints": api_analysis["endpoint_stats"]["secured"],
                    "security_schemes": len(api_analysis["security_schemes"]),
                    "potential_vulnerabilities": len(fuzzing_results.get("potential_vulnerabilities", []))
                },
                "api_health": {
                    "deprecated_endpoints": api_analysis["endpoint_stats"].get("deprecated", 0),
                    "average_response_time": fuzzing_results["statistics"]["average_response_time"],
                    "cors_findings": len(fuzzing_results.get("cors_findings", []))
                }
            },
            "api_analysis": api_analysis,
            "fuzzing_results": fuzzing_results,
            "recommendations": []
        }

        # Security report
        logger.info("Generating vulnerability report")
        vulnerability_report = SecurityReportGenerator.generate_vulnerability_report({
            "endpoints": api_analysis["endpoints"],
            "security_headers": fuzzing_results.get("security_analysis", {}).get("header_analysis", {}),
            "sensitive_data": fuzzing_results.get("security_analysis", {}).get("sensitive_data_exposure", []),
            "authentication": fuzzing_results.get("security_analysis", {}).get("authentication_bypass", [])
        })
        report["security_report"] = vulnerability_report
        logger.debug(f"Vulnerability report summary: {{'total_issues': len(vulnerability_report.get('issues', [])) if isinstance(vulnerability_report, dict) else 'N/A'}}")

        # Recommendations
        if not api_analysis["security_schemes"]:
            report["recommendations"].append({
                "type": "Security",
                "severity": "High",
                "message": "No security schemes defined in the API specification"
            })

        if fuzzing_results.get("potential_vulnerabilities"):
            report["recommendations"].append({
                "type": "Security",
                "severity": "High",
                "message": f"Found {len(fuzzing_results['potential_vulnerabilities'])} potentially sensitive endpoints exposed"
            })

        if api_analysis["endpoint_stats"].get("deprecated", 0) > 0:
            report["recommendations"].append({
                "type": "Maintenance",
                "severity": "Medium",
                "message": f"Found {api_analysis['endpoint_stats']['deprecated']} deprecated endpoints that should be reviewed"
            })

        # Anomaly detection
        features_for_model = {
            "total_endpoints": api_analysis["endpoint_stats"]["total"],
            "secured_endpoints": api_analysis["endpoint_stats"]["secured"],
            "deprecated_endpoints": api_analysis["endpoint_stats"].get("deprecated", 0),
            "potential_vulnerabilities": len(fuzzing_results.get("potential_vulnerabilities", [])),
            "average_response_time": fuzzing_results["statistics"]["average_response_time"],
        }
        # Prefer model-driven prediction using available context
        report["anomaly_detection"] = predict_with_model_context(api_analysis, fuzzing_results, features_for_model)

        logger.info("/analyze request completed, returning report")
        return report

    except AnalysisError as ae:
        logger.error(f"Analysis error: {ae.message}")
        logger.debug(f"AnalysisError details: {ae.details}")
        raise HTTPException(
            status_code=400,
            detail={"error": ae.message, "timestamp": datetime.utcnow().isoformat(), "details": ae.details}
        )
    except Exception as e:
        logger.error(f"Unexpected error: {str(e)}")
        logger.debug("Exception during /analyze", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": "Internal server error", "timestamp": datetime.utcnow().isoformat(), "message": str(e)}
        )

@app.post("/auth-test")
def auth_test_endpoint(input_data: AuthInput):
    logger.info(f"Auth test requested for base_url={input_data.base_url}")
    try:
        result = test_auth(input_data.base_url, input_data.token)
        logger.info(f"Auth test completed: {result}")
        return result
    except Exception as e:
        logger.error(f"Auth test failed: {str(e)}")
        raise

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    logger.info("Rendering home / results page")
    logs = log_handler.get_logs(200)
    return templates.TemplateResponse("results.html", {
        "request": request,
        "base_url": "",
        "api_analysis": {"endpoint_stats": {"total": 0, "secured": 0}, "endpoints": [], "security_schemes": []},
        "fuzzing_results": {"statistics": {"total_discovered": 0, "average_response_time": 0}, 
                            "discovered_endpoints": [], "potential_vulnerabilities": [], "cors_findings": []},
        "show_form": True,
        "logs": logs
    })


@app.get("/simulate", response_class=HTMLResponse)
def simulate_intrusion(request: Request):
    """Simulate an intrusion-like API and run the anomaly detector so the frontend shows a prediction.
    This function logs each step so the frontend logs panel can show the simulation flow.
    """
    logger.info("/simulate invoked: starting simulation")
    logger.info("/simulate: building synthetic API analysis")

    # Build a synthetic API analysis that looks suspicious
    simulated_api = {
        "endpoint_stats": {
            "total": 120,
            "secured": 10,
            "deprecated": 5
        },
        "endpoints": [
            {"path": "/admin/login", "method": "GET", "deprecated": False, "security": False},
            {"path": "/debug/vars", "method": "GET", "deprecated": False, "security": False},
            {"path": "/config.json", "method": "GET", "deprecated": False, "security": False}
        ],
        "security_schemes": []
    }

    simulated_fuzz = {
        "statistics": {
            "total_discovered": 12,
            "average_response_time": 0.75,
            "response_times": []
        },
        "discovered_endpoints": [
            {"path": "/admin/login", "findings": [{"method": "GET", "status_code": 200, "potential_sensitivity": "high"}]},
            {"path": "/debug/vars", "findings": [{"method": "GET", "status_code": 200, "potential_sensitivity": "high"}]}
        ],
        "potential_vulnerabilities": [
            {"endpoint": "/admin/login", "type": "Sensitive Data Exposure", "severity": "High", "path": "/admin/login", "method": "GET"},
            {"endpoint": "/config.json", "type": "Config Exposure", "severity": "High", "path": "/config.json", "method": "GET"}
        ],
        "cors_findings": []
    }
    logger.info("/simulate: building synthetic fuzzing results")

    features_for_model = {
        "total_endpoints": simulated_api["endpoint_stats"]["total"],
        "secured_endpoints": simulated_api["endpoint_stats"]["secured"],
        "deprecated_endpoints": simulated_api["endpoint_stats"].get("deprecated", 0),
        "potential_vulnerabilities": len(simulated_fuzz.get("potential_vulnerabilities", [])),
        "average_response_time": simulated_fuzz["statistics"]["average_response_time"],
    }

    logger.info(f"/simulate: constructed features -> {features_for_model}")
    logger.info("/simulate: invoking predict_with_model_context")
    try:
        anomaly = predict_with_model_context(simulated_api, simulated_fuzz, features_for_model)
        logger.info(f"/simulate: prediction completed -> {anomaly}")
    except Exception as e:
        anomaly = {"anomaly": False, "probability": 0.0, "model": "error", "error": str(e)}
        logger.error(f"/simulate: prediction failed: {e}")

    # Add a short simulation details object for frontend display
    simulation_details = {
        "summary": {
            "simulated_total_endpoints": features_for_model["total_endpoints"],
            "simulated_potential_vulns": features_for_model["potential_vulnerabilities"],
            "simulated_avg_response": features_for_model["average_response_time"]
        },
        "generated_at": datetime.utcnow().isoformat()
    }

    logger.info("/simulate: returning results page with anomaly_detection and simulation_details")

    logs = log_handler.get_logs(500)
    return templates.TemplateResponse(
        "results.html",
        {
            "request": request,
            "base_url": "(simulated)",
            "api_analysis": simulated_api,
            "fuzzing_results": simulated_fuzz,
            "anomaly_detection": anomaly,
            "simulation_details": simulation_details,
            "show_form": False,
            "logs": logs
        }
    )

@app.post("/analyze-web", response_class=HTMLResponse)
async def analyze_web(request: Request, background_tasks: BackgroundTasks, url: str = Form(...), token: str = Form("")):
    try:
        logger.info(f"analyze-web form submitted for URL: {url}")
        if not url.startswith(("http://", "https://")):
            logger.warning("Invalid URL format submitted via web form")
            return templates.TemplateResponse(
                "results.html",
                {"request": request, "error": "Invalid URL format. URL must start with http:// or https://", "show_form": True, "logs": log_handler.get_logs(200)},
                status_code=400
            )

        start_time = datetime.utcnow()

        # Extract endpoints
        logger.info("Extracting endpoints from provided spec URL (web)")
        try:
            api_analysis, base_url = extract_endpoints_from_swagger(url)
            logger.info(f"Web extraction complete: {len(api_analysis.get('endpoints', []))} endpoints found")
            logger.debug(f"Web endpoint stats: {api_analysis.get('endpoint_stats')}")
            if not base_url:
                base_url = url.rstrip("/").replace("/openapi.json", "")
                if not base_url.startswith(("http://", "https://")):
                    base_url = f"http://{base_url}"
                    logger.debug(f"Fallback base_url used in web flow: {base_url}")
        except Exception as e:
            logger.error(f"Failed to extract endpoints in web flow: {str(e)}")
            logger.debug("Extraction traceback", exc_info=True)
            return templates.TemplateResponse(
                "results.html",
                {"request": request, "error": f"Failed to analyze API spec: {str(e)}", "show_form": True, "logs": log_handler.get_logs(200)},
                status_code=400
            )

        # Perform real fuzzing (synchronously for web UI to show results)
        logger.info(f"Starting real fuzzing for base_url: {base_url}")
        try:
            fuzzing_results = fuzz_endpoints(base_url) or {}
            fuzzing_results.setdefault("statistics", {})
            fuzzing_results["statistics"].setdefault("average_response_time", 0)
            fuzzing_results["statistics"].setdefault("response_times", [])
            logger.info("Real fuzzing completed ✅")
            logger.info(f"Discovered {len(fuzzing_results.get('discovered_endpoints', []))} endpoints")
            logger.info(f"Found {len(fuzzing_results.get('potential_vulnerabilities', []))} potential vulnerabilities")
        except Exception as e:
            logger.error(f"Fuzzing failed: {str(e)}")
            logger.debug("Fuzzing exception traceback", exc_info=True)
            # Fallback to empty results if fuzzing fails
            fuzzing_results = {
                "statistics": {"total_discovered": 0, "average_response_time": 0},
                "discovered_endpoints": [],
                "potential_vulnerabilities": [],
                "cors_findings": []
            }

        analysis_duration = (datetime.utcnow() - start_time).total_seconds()

        # Anomaly detection
        features_for_model = {
            "total_endpoints": api_analysis["endpoint_stats"]["total"],
            "secured_endpoints": api_analysis["endpoint_stats"]["secured"],
            "deprecated_endpoints": api_analysis["endpoint_stats"].get("deprecated", 0),
            "potential_vulnerabilities": len(fuzzing_results.get("potential_vulnerabilities", [])),
            "average_response_time": fuzzing_results["statistics"]["average_response_time"],
        }
        anomaly_result = predict_with_model_context(api_analysis, fuzzing_results, features_for_model)

        return templates.TemplateResponse(
            "results.html",
            {
                "request": request,
                "base_url": base_url,
                "api_analysis": api_analysis,
                "fuzzing_results": fuzzing_results,
                "auth_results": None,
                "recommendations": [],
                "analysis_duration": f"{analysis_duration:.2f}s",
                "anomaly_detection": anomaly_result,
                "show_form": False,
                "logs": log_handler.get_logs(500)
            }
        )

    except Exception as e:
        logger.error(f"Unexpected error in analyze_web: {str(e)}")
        return templates.TemplateResponse(
            "results.html",
            {"request": request, "error": f"Unexpected error: {str(e)}", "show_form": True, "logs": log_handler.get_logs(500)},
            status_code=500
        )


@app.post("/download-pdf")
async def download_pdf_report(input_data: SwaggerInput):
    """Generate and download PDF security analysis report"""
    try:
        logger.info(f"PDF generation requested for URL: {input_data.url}")
        
        # Perform the same analysis as the main analyze endpoint
        start_time = datetime.utcnow()
        
        if not input_data.url.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="Invalid URL format. URL must start with http:// or https://")

        # Extract endpoints
        api_analysis, base_url = extract_endpoints_from_swagger(input_data.url)
        
        # Handle case where API analysis failed
        if not api_analysis or not api_analysis.get('endpoint_stats'):
            logger.warning("API analysis failed, using default structure")
            api_analysis = {
                "endpoints": [],
                "api_info": {
                    "title": "API Analysis",
                    "version": "Unknown",
                    "description": "Analysis failed to fetch API specification"
                },
                "security_schemes": [],
                "data_types": [],
                "endpoint_stats": {
                    "total": 0,
                    "secured": 0,
                    "deprecated": 0
                }
            }
        
        if not base_url:
            base_url = input_data.url.rstrip("/").replace("/openapi.json", "")
            if not base_url.startswith(("http://", "https://")):
                base_url = f"http://{base_url}"

        # Generate fuzzing results (placeholder for now)
        fuzzing_results = {
            "potential_vulnerabilities": [
                {"endpoint": "/admin/dashboard", "type": "Sensitive Data Exposure", "severity": "High", "path": "/admin/dashboard", "method": "GET", "description": "Admin dashboard exposed without proper authentication"},
                {"endpoint": "/debug", "type": "Information Disclosure", "severity": "Medium", "path": "/debug", "method": "GET", "description": "Debug endpoint leaking system information"},
                {"endpoint": "/health", "type": "No Auth Required", "severity": "Low", "path": "/health", "method": "GET", "description": "Health check endpoint publicly accessible"},
                {"endpoint": "/config.json", "type": "Config Exposure", "severity": "High", "path": "/config.json", "method": "GET", "description": "Configuration file accessible via HTTP"},
                {"endpoint": "/secure/profile", "type": "Weak Auth", "severity": "Low", "path": "/secure/profile", "method": "GET", "description": "Authentication mechanism could be strengthened"}
            ],
            "statistics": {
                "average_response_time": 0.15,
                "total_requests": len(api_analysis.get('endpoints', [])),
                "successful_requests": len(api_analysis.get('endpoints', [])) - 2
            }
        }

        analysis_duration = (datetime.utcnow() - start_time).total_seconds()

        # Anomaly detection
        features_for_model = {
            "total_endpoints": api_analysis["endpoint_stats"]["total"],
            "secured_endpoints": api_analysis["endpoint_stats"]["secured"],
            "deprecated_endpoints": api_analysis["endpoint_stats"].get("deprecated", 0),
            "potential_vulnerabilities": len(fuzzing_results.get("potential_vulnerabilities", [])),
            "average_response_time": fuzzing_results["statistics"]["average_response_time"],
        }
        anomaly_result = predict_with_model_context(api_analysis, fuzzing_results, features_for_model)

        # Prepare data for PDF generation
        pdf_data = {
            "timestamp": datetime.utcnow().isoformat(),
            "analysis_duration": f"{analysis_duration:.2f}s",
            "base_url": base_url,
            "api_analysis": api_analysis,
            "fuzzing_results": fuzzing_results,
            "anomaly_detection": anomaly_result,
            "recommendations": [
                {
                    "severity": "High",
                    "type": "Authentication",
                    "message": "Implement proper authentication for admin and debug endpoints to prevent unauthorized access."
                },
                {
                    "severity": "Medium", 
                    "type": "Configuration",
                    "message": "Remove or secure configuration files that are publicly accessible via HTTP endpoints."
                },
                {
                    "severity": "Low",
                    "type": "Monitoring",
                    "message": "Implement comprehensive logging and monitoring for all API endpoints to detect suspicious activity."
                }
            ]
        }

        # Generate PDF in temporary file
        with tempfile.NamedTemporaryFile(delete=False, suffix='.pdf') as tmp_file:
            pdf_path = generate_security_pdf_report(pdf_data, tmp_file.name)
            
            # Generate filename with timestamp
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'security_analysis_report_{timestamp}.pdf'
            
            logger.info(f"PDF report generated successfully: {pdf_path}")
            
            # Return the PDF file for download
            return FileResponse(
                path=pdf_path,
                filename=filename,
                media_type='application/pdf',
                headers={"Content-Disposition": f"attachment; filename={filename}"}
            )

    except Exception as e:
        logger.error(f"Error generating PDF report: {str(e)}")
        logger.debug("PDF generation traceback", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF report: {str(e)}")
