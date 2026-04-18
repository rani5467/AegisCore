#!/usr/bin/env python3
"""
CyberAI Agent — Backend Verification Script
Tests all key endpoints to ensure the backend is operational.
Usage: python3 verify_backend.py
"""

import requests
import sys
import time

BASE_URL = "http://127.0.0.1:8000"
GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
NC = "\033[0m"

def ok(msg):  print(f"  {GREEN}[✓]{NC} {msg}")
def err(msg): print(f"  {RED}[✗]{NC} {msg}")
def info(msg): print(f"  {CYAN}[*]{NC} {msg}")

results = {"pass": 0, "fail": 0}

def test(name, func):
    try:
        if func():
            ok(name)
            results["pass"] += 1
        else:
            err(name)
            results["fail"] += 1
    except Exception as e:
        err(f"{name} — {e}")
        results["fail"] += 1

def test_health():
    r = requests.get(f"{BASE_URL}/api/health", timeout=5)
    return r.status_code == 200 and r.json().get("status") == "operational"

def test_login():
    r = requests.post(f"{BASE_URL}/api/auth/login", data={"username": "admin", "password": "admin123"}, timeout=5)
    if r.status_code == 200:
        token = r.json().get("access_token")
        return bool(token)
    return False

def get_token():
    r = requests.post(f"{BASE_URL}/api/auth/login", data={"username": "admin", "password": "admin123"}, timeout=5)
    return r.json().get("access_token") if r.status_code == 200 else None

def test_me(token):
    r = requests.get(f"{BASE_URL}/api/auth/me", headers={"Authorization": f"Bearer {token}"}, timeout=5)
    return r.status_code == 200 and r.json().get("username") == "admin"

def test_dashboard(token):
    r = requests.get(f"{BASE_URL}/api/dashboard/stats", headers={"Authorization": f"Bearer {token}"}, timeout=5)
    return r.status_code == 200 and "threats_active" in r.json()

def test_cve_feed():
    r = requests.get(f"{BASE_URL}/api/threat/cve-feed", timeout=10)
    return r.status_code == 200 and "cves" in r.json()

def test_alerts(token):
    r = requests.get(f"{BASE_URL}/api/alerts", headers={"Authorization": f"Bearer {token}"}, timeout=5)
    return r.status_code == 200 and "alerts" in r.json()

def test_rules(token):
    r = requests.get(f"{BASE_URL}/api/soc/rules", headers={"Authorization": f"Bearer {token}"}, timeout=5)
    return r.status_code == 200 and "rules" in r.json()

def test_learning(token):
    r = requests.get(f"{BASE_URL}/api/ai/learning-log", headers={"Authorization": f"Bearer {token}"}, timeout=5)
    return r.status_code == 200 and "log" in r.json()

def test_frontend():
    r = requests.get(f"{BASE_URL}/", timeout=5)
    return r.status_code == 200 and "html" in r.headers.get("content-type", "")

if __name__ == "__main__":
    print(f"\n{CYAN}╔═══════════════════════════════════════════╗{NC}")
    print(f"{CYAN}║  CYBER AI AGENT — VERIFICATION BACKEND    ║{NC}")
    print(f"{CYAN}╚═══════════════════════════════════════════╝{NC}\n")
    
    info(f"URL: {BASE_URL}")
    print()
    
    # Basic connectivity
    test("Health endpoint (/api/health)", test_health)
    test("CVE Feed (/api/threat/cve-feed)", test_cve_feed)
    test("Frontend served (/)", test_frontend)
    
    # Auth
    test("Login admin (/api/auth/login)", test_login)
    
    token = get_token()
    if token:
        info(f"Token: {token[:15]}...")
        print()
        
        # Protected endpoints
        test("Auth /api/auth/me", lambda: test_me(token))
        test("Dashboard stats", lambda: test_dashboard(token))
        test("Alerts list", lambda: test_alerts(token))
        test("SOC Rules", lambda: test_rules(token))
        test("AI Learning Log", lambda: test_learning(token))
    else:
        err("Cannot test protected endpoints — no token")
    
    # Summary
    print()
    total = results["pass"] + results["fail"]
    if results["fail"] == 0:
        print(f"  {GREEN}✅ ALL {total} TESTS PASSED{NC}")
    else:
        print(f"  {RED}❌ {results['fail']}/{total} TESTS FAILED{NC}")
    
    sys.exit(1 if results["fail"] > 0 else 0)
