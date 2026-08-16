#!/usr/bin/env python3
"""
Simple test script for PDF generation functionality
"""

import sys
import os
import tempfile
from datetime import datetime

# Add the project directory to Python path
sys.path.insert(0, '/Users/nithinpatil/Desktop/mp')

from app.pdf_generator import generate_security_pdf_report

def test_pdf_generation():
    """Test PDF generation with sample data"""
    
    # Sample data structure matching what the API would generate
    sample_data = {
        "timestamp": datetime.utcnow().isoformat(),
        "analysis_duration": "2.35s",
        "base_url": "https://petstore.swagger.io/v2",
        "api_analysis": {
            "api_info": {
                "title": "Swagger Petstore API",
                "version": "1.0.0",
                "description": "A sample API for testing security analysis"
            },
            "endpoint_stats": {
                "total": 12,
                "secured": 8,
                "deprecated": 2
            },
            "endpoints": [
                {"path": "/pet", "method": "POST", "security": True, "deprecated": False},
                {"path": "/pet/{petId}", "method": "GET", "security": True, "deprecated": False},
                {"path": "/pet/{petId}", "method": "PUT", "security": True, "deprecated": False},
                {"path": "/pet/{petId}", "method": "DELETE", "security": True, "deprecated": False},
                {"path": "/pet/findByStatus", "method": "GET", "security": True, "deprecated": False},
                {"path": "/pet/findByTags", "method": "GET", "security": True, "deprecated": True},
                {"path": "/store/inventory", "method": "GET", "security": True, "deprecated": False},
                {"path": "/store/order", "method": "POST", "security": False, "deprecated": False},
                {"path": "/store/order/{orderId}", "method": "GET", "security": False, "deprecated": False},
                {"path": "/store/order/{orderId}", "method": "DELETE", "security": False, "deprecated": False},
                {"path": "/user", "method": "POST", "security": True, "deprecated": False},
                {"path": "/user/login", "method": "GET", "security": False, "deprecated": True}
            ],
            "security_schemes": [
                {"name": "api_key", "type": "apiKey", "description": "API Key authentication"}
            ]
        },
        "fuzzing_results": {
            "potential_vulnerabilities": [
                {
                    "endpoint": "/store/order",
                    "type": "Missing Authentication",
                    "severity": "High",
                    "path": "/store/order",
                    "method": "POST",
                    "description": "Order creation endpoint lacks proper authentication"
                },
                {
                    "endpoint": "/user/login",
                    "type": "Deprecated Endpoint",
                    "severity": "Medium",
                    "path": "/user/login",
                    "method": "GET",
                    "description": "Login endpoint is deprecated and should be updated"
                },
                {
                    "endpoint": "/store/order/{orderId}",
                    "type": "No Authorization Check",
                    "severity": "Low",
                    "path": "/store/order/{orderId}",
                    "method": "GET",
                    "description": "Order retrieval may not verify user ownership"
                }
            ],
            "statistics": {
                "average_response_time": 0.125,
                "total_requests": 12,
                "successful_requests": 10
            }
        },
        "anomaly_detection": {
            "anomaly": False,
            "probability": 0.23,
            "model": "random_forest"
        },
        "recommendations": [
            {
                "severity": "High",
                "type": "Authentication",
                "message": "Implement proper authentication for order management endpoints"
            },
            {
                "severity": "Medium",
                "type": "Deprecation",
                "message": "Update or remove deprecated endpoints to maintain API security"
            },
            {
                "severity": "Low",
                "type": "Authorization",
                "message": "Add user ownership verification for resource access endpoints"
            }
        ]
    }
    
    try:
        print("🔧 Testing PDF generation...")
        
        # Generate PDF in current directory
        output_path = os.path.join(os.getcwd(), "test_security_report.pdf")
        result_path = generate_security_pdf_report(sample_data, output_path)
        
        if os.path.exists(result_path):
            file_size = os.path.getsize(result_path)
            print(f"✅ PDF generated successfully!")
            print(f"📄 File: {result_path}")
            print(f"📊 Size: {file_size} bytes")
            return True
        else:
            print("❌ PDF file was not created")
            return False
            
    except Exception as e:
        print(f"❌ Error generating PDF: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    print("🚀 Starting PDF Generation Test")
    print("=" * 50)
    
    success = test_pdf_generation()
    
    print("=" * 50)
    if success:
        print("🎉 Test completed successfully!")
        sys.exit(0)
    else:
        print("💥 Test failed!")
        sys.exit(1)