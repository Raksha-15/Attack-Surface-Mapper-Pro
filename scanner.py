import socket
import ssl
import whois
import dns.resolver
import requests
import threading
import urllib3
import re
from concurrent.futures import ThreadPoolExecutor

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

COMMON_PORTS = [
    21, 22, 23, 25, 53,
    80, 110, 143, 443,
    445, 587, 993, 995,
    3306, 3389, 5432,
    8080, 8443
]

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]

class AttackSurfaceScanner:
    def __init__(self, target):
        self.target = target.replace("https://", "").replace("http://", "").split("/")[0]
        self.results = {
            "target": self.target,
            "ip": "",
            "whois": {},
            "dns": {},
            "subdomains": [],  # New storage array
            "ports": [],
            "headers": {},
            "ssl": {},
            "risk_score": 0,
            "findings": []
        }
        self.lock = threading.Lock()

    def resolve_ip(self):
        try:
            ip = socket.gethostbyname(self.target)
            self.results["ip"] = ip
            return ip
        except:
            return None

    def whois_lookup(self):
        try:
            data = whois.whois(self.target)
            self.results["whois"] = {
                "domain": str(data.get("domain_name")),
                "registrar": str(data.get("registrar")),
                "creation_date": str(data.get("creation_date")),
                "expiration_date": str(data.get("expiration_date")),
                "name_servers": str(data.get("name_servers"))
            }
        except Exception as e:
            self.results["whois"] = {"error": str(e)}

    def dns_lookup(self):
        records = {}
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
        for rtype in record_types:
            try:
                answers = dns.resolver.resolve(self.target, rtype)
                records[rtype] = [str(a) for a in answers]
            except:
                records[rtype] = []
        self.results["dns"] = records

    #################################################################
    # SUBDOMAIN ENUMERATION (VIA CRT.SH)
    #################################################################
    def enumerate_subdomains(self):
        subdomains_found = set()
        try:
            # Query the Certificate Transparency log via crt.sh JSON API
            url = f"https://crt.sh/?q=%.{self.target}&output=json"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                for item in data:
                    name_value = item.get("name_value", "")
                    # Clean up wildcards and split multiple domains separated by newlines
                    for sub in name_value.split("\n"):
                        sub = sub.strip().lower()
                        if "*" not in sub and sub.endswith(self.target):
                            subdomains_found.add(sub)
        except Exception:
            pass # Fail silently if the external API behaves poorly
            
        self.results["subdomains"] = sorted(list(subdomains_found))

    def scan_port(self, port):
        ip = self.results["ip"]
        if not ip:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        try:
            result = sock.connect_ex((ip, port))
            if result == 0:
                with self.lock:
                    self.results["ports"].append(port)
        finally:
            sock.close()

    def port_scan(self):
        if not self.results["ip"]:
            return
        with ThreadPoolExecutor(max_workers=50) as executor:
            executor.map(self.scan_port, COMMON_PORTS)
        self.results["ports"].sort()

    def security_headers(self):
        headers_found = {}
        urls = [f"https://{self.target}", f"http://{self.target}"]
        response = None

        for url in urls:
            try:
                response = requests.get(url, timeout=4, allow_redirects=True, verify=False)
                break
            except:
                continue

        if response is None:
            self.results["headers"] = {h: "Missing" for h in SECURITY_HEADERS}
            return

        for header in SECURITY_HEADERS:
            headers_found[header] = response.headers.get(header, "Missing")
        self.results["headers"] = headers_found

    def ssl_info(self):
        ip = self.results["ip"]
        if not ip:
            self.results["ssl"] = {"error": "No IP resolved to perform SSL check"}
            return
        try:
            context = ssl.create_default_context()
            with socket.create_connection((ip, 443), timeout=4) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as s:
                    cert = s.getpeercert()
                    self.results["ssl"] = {
                        "issuer": str(cert.get("issuer")),
                        "subject": str(cert.get("subject")),
                        "version": cert.get("version"),
                        "serial_number": cert.get("serialNumber"),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter")
                    }
        except Exception as e:
            self.results["ssl"] = {"error": str(e)}

    def generate_findings(self):
        findings = []
        headers = self.results["headers"]
        for header, value in headers.items():
            if value == "Missing":
                findings.append(f"Missing security header: {header}")

        ports = self.results["ports"]
        risky_ports = [21, 23, 445, 3389, 3306]
        for port in risky_ports:
            if port in ports:
                findings.append(f"Potentially risky service exposed on port {port}")

        if "error" in self.results["ssl"] or not self.results["ssl"]:
            findings.append("SSL/TLS information missing or invalid")
            
        # Optional Finding if too many subdomains are visible
        if len(self.results["subdomains"]) > 15:
            findings.append(f"Large sub-domain footprint detected ({len(self.results['subdomains'])} domains)")

        self.results["findings"] = findings

    def calculate_risk_score(self):
        score = 0
        headers = self.results["headers"]
        for value in headers.values():
            if value == "Missing":
                score += 10

        ports = self.results["ports"]
        if 21 in ports: score += 10
        if 23 in ports: score += 20
        if 445 in ports: score += 15
        if 3389 in ports: score += 15
        if 3306 in ports: score += 10

        if score > 100:
            score = 100
        self.results["risk_score"] = score

    def run_scan(self):
        self.resolve_ip()
        self.whois_lookup()
        self.dns_lookup()
        self.enumerate_subdomains()  # Integrated into main sequence
        self.port_scan()
        self.security_headers()
        self.ssl_info()
        self.generate_findings()
        self.calculate_risk_score()
        return self.results