from enum import Enum
from typing import Dict, List, Any, Optional

class TargetType(Enum):
    WEB_APPLICATION = "web_application"
    NETWORK_HOST = "network_host"
    API_ENDPOINT = "api_endpoint"
    CLOUD_SERVICE = "cloud_service"
    MOBILE_APP = "mobile_app"
    BINARY_FILE = "binary_file"
    UNKNOWN = "unknown"

class TechnologyStack(Enum):
    APACHE = "apache"
    NGINX = "nginx"
    IIS = "iis"
    NODEJS = "nodejs"
    PHP = "php"
    PYTHON = "python"
    JAVA = "java"
    DOTNET = "dotnet"
    WORDPRESS = "wordpress"
    DRUPAL = "drupal"
    JOOMLA = "joomla"
    REACT = "react"
    ANGULAR = "angular"
    VUE = "vue"
    UNKNOWN = "unknown"

TOOL_EFFECTIVENESS = {
    TargetType.WEB_APPLICATION.value: {
        "nmap": 0.8, "gobuster": 0.9, "nuclei": 0.95, "nikto": 0.85, "sqlmap": 0.9,
        "ffuf": 0.9, "katana": 0.88, "httpx": 0.85, "wpscan": 0.95, "jaeles": 0.92, "dalfox": 0.93
    },
    TargetType.NETWORK_HOST.value: {
        "nmap": 0.95, "masscan": 0.92, "rustscan": 0.9, "autorecon": 0.95,
        "enum4linux-ng": 0.88, "smbmap": 0.85, "responder": 0.88, "hydra": 0.8
    },
    TargetType.API_ENDPOINT.value: {
        "nuclei": 0.9, "ffuf": 0.85, "arjun": 0.95, "paramspider": 0.88, "httpx": 0.9, "x8": 0.92
    },
    TargetType.BINARY_FILE.value: {
        "ghidra": 0.95, "radare2": 0.9, "gdb-peda": 0.92, "angr": 0.88, "pwntools": 0.9, "ropper": 0.88
    }
}

ATTACK_PATTERNS = {
    "web_reconnaissance": [
        {"tool": "nmap", "priority": 1, "params": {"scan_type": "-sV -sC", "ports": "80,443,8080,8443"}},
        {"tool": "httpx", "priority": 2, "params": {"probe": True, "tech_detect": True}},
        {"tool": "katana", "priority": 3, "params": {"depth": 3, "js_crawl": True}},
        {"tool": "nuclei", "priority": 4, "params": {"severity": "critical,high", "tags": "tech"}},
        {"tool": "gobuster", "priority": 5, "params": {"mode": "dir", "extensions": "php,html,js,txt"}}
    ],
    "network_discovery": [
        {"tool": "rustscan", "priority": 1, "params": {"ulimit": 5000, "scripts": True}},
        {"tool": "nmap", "priority": 2, "params": {"scan_type": "-sV -sC", "aggressive": True}},
        {"tool": "enum4linux-ng", "priority": 3, "params": {"shares": True, "users": True}}
    ],
    "vulnerability_assessment": [
        {"tool": "nuclei", "priority": 1, "params": {"severity": "critical,high,medium", "update": True}},
        {"tool": "nikto", "priority": 2, "params": {"comprehensive": True}},
        {"tool": "sqlmap", "priority": 3, "params": {"crawl": 2, "batch": True}}
    ]
}

TECHNOLOGY_SIGNATURES = {
    "headers": {
        TechnologyStack.APACHE.value: ["Apache", "apache"],
        TechnologyStack.NGINX.value: ["nginx", "Nginx"],
        TechnologyStack.PHP.value: ["PHP", "X-Powered-By: PHP"],
        TechnologyStack.NODEJS.value: ["Express", "X-Powered-By: Express"]
    },
    "content": {
        TechnologyStack.WORDPRESS.value: ["wp-content", "wp-includes", "WordPress"],
        TechnologyStack.REACT.value: ["React", "react", "__REACT_DEVTOOLS"]
    }
}
