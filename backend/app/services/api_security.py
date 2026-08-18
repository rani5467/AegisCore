import json
import shlex
import logging
from typing import Optional

_logger = logging.getLogger(__name__)


class APISecurityTester:
    def __init__(self, target_url: str):
        self.target = target_url.rstrip("/")
        self.results: list[dict] = []

    def generate_discovery_commands(self) -> list[list[str]]:
        t = self.target
        return [
            ["curl", "-s", "-D-", t],
            ["curl", "-s", "-D-", f"{t}/api"],
            ["curl", "-s", f"{t}/swagger.json"],
            ["curl", "-s", f"{t}/openapi.json"],
            ["curl", "-s", "-X", "POST", "-H", "Content-Type: application/json",
             "-d", '{"query":"query{__schema{types{name}}}"}', f"{t}/graphql"],
        ]

    def generate_auth_commands(self) -> list[list[str]]:
        t = self.target
        return [
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", t],
            ["curl", "-s", "-H", "Authorization: Bearer", t],
            ["curl", "-s", "-H",
             "Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.",
             t],
        ]

    def generate_fuzz_commands(self) -> list[list[str]]:
        t = self.target
        return [
            ["curl", "-s", "-X", "POST", t, "-H", "Content-Type: application/json",
             "-d", '{"test":1}'],
            ["curl", "-s", "-X", "PUT", t, "-H", "Content-Type: application/json",
             "-d", '{"test":1}'],
            ["curl", "-s", "-X", "PATCH", t, "-H", "Content-Type: application/json",
             "-d", '{"test":1}'],
            ["curl", "-s", "-X", "DELETE", t],
        ]

    def generate_sqli_commands(self) -> list[list[str]]:
        t = self.target
        return [
            ["curl", "-s", "-G", t, "--data-urlencode", "id=1"],
            ["curl", "-s", "-G", t, "--data-urlencode", "id=1' OR '1'='1"],
            ["curl", "-s", "-G", t, "--data-urlencode", "id=1 AND 1=1"],
            ["curl", "-s", "-G", t, "--data-urlencode", "id=1 AND 1=2"],
        ]

    def generate_graphql_commands(self) -> list[list[str]]:
        t = self.target
        introspection_query = '{"query":"query{__schema{types{name fields{name type{name kind}}}}}}'
        return [
            ["curl", "-s", "-X", "POST", f"{t}/graphql", "-H", "Content-Type: application/json",
             "-d", introspection_query],
            ["curl", "-s", "-X", "POST", f"{t}/graphql", "-H", "Content-Type: application/json",
             "-d", '{"query":"query{__typename}"}'],
        ]

    def generate_jwt_commands(self) -> list[str]:
        return [
            f"curl -s -D- {shlex.quote(self.target)} | grep -i 'bearer\\|jwt\\|token' | head -10",
            f"echo 'JWT Analysis: Copy any JWT token and decode with: python3 -c \"import base64,json,sys; print(json.loads(base64.urlsafe_b64decode(sys.argv[1].split(\\\".\\\")[1]+\\\"==\\\").decode()))\" <token>'",
        ]


async def run_api_discovery(target_url: str) -> str:
    from app.services.gated_exec import gated_exec
    tester = APISecurityTester(target_url)
    results = {"target": target_url, "endpoints": [], "auth": [], "technologies": []}
    for argv in tester.generate_discovery_commands():
        res = await gated_exec(argv, source="api-security", timeout=30)
        if res.return_code == 0 and res.stdout.strip():
            results["endpoints"].append({"command": " ".join(argv), "output": res.stdout[:500]})
    return json.dumps(results, indent=2)


async def run_api_auth_test(target_url: str) -> str:
    from app.services.gated_exec import gated_exec
    tester = APISecurityTester(target_url)
    results = {"target": target_url, "tests": []}
    for argv in tester.generate_auth_commands():
        res = await gated_exec(argv, source="api-security", timeout=30)
        results["tests"].append({"command": " ".join(argv), "output": (res.stdout or res.stderr)[:300], "code": res.return_code})
    return json.dumps(results, indent=2)


async def run_api_fuzz(target_url: str) -> str:
    from app.services.gated_exec import gated_exec
    tester = APISecurityTester(target_url)
    results = {"target": target_url, "fuzz_results": [], "sqli_tests": []}
    for argv in tester.generate_fuzz_commands():
        res = await gated_exec(argv, source="api-security", timeout=30)
        results["fuzz_results"].append({"command": " ".join(argv), "status": res.stdout[:100] if res.return_code == 0 else "error", "code": res.return_code})
    for argv in tester.generate_sqli_commands():
        res = await gated_exec(argv, source="api-security", timeout=30)
        results["sqli_tests"].append({"command": " ".join(argv), "length": len(res.stdout), "code": res.return_code})
    return json.dumps(results, indent=2)


async def run_graphql_scan(target_url: str) -> str:
    from app.services.gated_exec import gated_exec
    tester = APISecurityTester(target_url)
    results = {"target": target_url, "graphql": []}
    for argv in tester.generate_graphql_commands():
        res = await gated_exec(argv, source="api-security", timeout=30)
        results["graphql"].append({"command": " ".join(argv), "output": (res.stdout or res.stderr)[:500], "code": res.return_code})
    return json.dumps(results, indent=2)
