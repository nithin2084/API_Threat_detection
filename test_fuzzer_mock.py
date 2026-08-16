#!/usr/bin/env python3
"""Test fuzzer against the mock API"""

from app.fuzzer import fuzz_endpoints
import json

# Test with mock API localhost
print("Testing fuzzer against localhost:8001 (mock API)...")
print("Make sure mock API is running first: uvicorn app.mock_api_medium:app --port 8001")
print()

result = fuzz_endpoints('http://localhost:8001')

print('✓ Fuzzer completed')
print(f'Discovered endpoints: {len(result.get("discovered_endpoints", []))}')
print(f'Potential vulnerabilities: {len(result.get("potential_vulnerabilities", []))}')
print(f'CORS findings: {len(result.get("cors_findings", []))}')
print('Statistics:', json.dumps(result.get('statistics', {}), indent=2))
print()

if result.get('discovered_endpoints'):
    print('Top discovered endpoints:')
    for ep in result['discovered_endpoints'][:5]:
        print(f"\n  Path: {ep['path']}")
        print(f"  Methods: {len(ep.get('findings', []))}")
        if ep.get('findings'):
            for finding in ep['findings'][:2]:
                print(f"    - {finding['method']} → {finding['status_code']}")

if result.get('potential_vulnerabilities'):
    print('\n🚨 Potential Vulnerabilities Found:')
    for vuln in result['potential_vulnerabilities'][:5]:
        print(f"  - {vuln.get('type')} at {vuln.get('path')} (Severity: {vuln.get('severity')})")
