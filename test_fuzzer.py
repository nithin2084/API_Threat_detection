#!/usr/bin/env python3
"""Quick test to verify the fuzzer actually makes HTTP requests"""

from app.fuzzer import fuzz_endpoints
import json

# Test with httpbin to see if it actually makes HTTP requests
print("Testing fuzzer against httpbin.org...")
result = fuzz_endpoints('http://httpbin.org')

print('✓ Fuzzer completed')
print(f'Discovered endpoints: {len(result.get("discovered_endpoints", []))}')
print(f'Potential vulnerabilities: {len(result.get("potential_vulnerabilities", []))}')
print(f'CORS findings: {len(result.get("cors_findings", []))}')
print('Statistics:', json.dumps(result.get('statistics', {}), indent=2))
print()

if result.get('discovered_endpoints'):
    print('Sample discovered endpoints:')
    for ep in result['discovered_endpoints'][:3]:
        print(f"\n  Path: {ep['path']}")
        print(f"  Findings: {len(ep.get('findings', []))} methods responded")
        if ep.get('findings'):
            for finding in ep['findings'][:2]:
                print(f"    - {finding['method']} returned {finding['status_code']}")
        
        # Check for security analysis
        sec = ep.get('security_analysis', {})
        if sec.get('header_analysis'):
            print(f"    Header analysis: {len(sec['header_analysis'].get('missing_security_headers', []))} missing security headers")
