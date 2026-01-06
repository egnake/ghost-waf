#!/usr/bin/env python3
"""
Ghost-WAF - Web Application Firewall Tespit ve Bypass Test Aracı
Ghost Security Suite'in bir parçasıdır.

Geliştirici: egnake
Versiyon: 1.0.0
"""

import argparse
import json
import re
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any

import requests
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.table import Table
from rich.text import Text
from rich import box

try:
    from fake_useragent import UserAgent
    UA_AVAILABLE = True
except ImportError:
    UA_AVAILABLE = False

console = Console()

# ============================================================================
# SABİTLER VE YAPILANDIRMA
# ============================================================================

BANNER = r"""
   ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗    ██╗    ██╗ █████╗ ███████╗
  ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝    ██║    ██║██╔══██╗██╔════╝
  ██║  ███╗███████║██║   ██║███████╗   ██║       ██║ █╗ ██║███████║█████╗  
  ██║   ██║██╔══██║██║   ██║╚════██║   ██║       ██║███╗██║██╔══██║██╔══╝  
  ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║       ╚███╔███╔╝██║  ██║██║     
   ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝        ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝     
                                                                            
         ⚡ WAF Tespit & Bypass Test Aracı ⚡
                   Ghost Security Suite
"""

VERSION = "1.0.0"
AUTHOR = "egnake"

DEFAULT_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
]

# WAF'ı tetiklemek için kullanılan payload'lar
TRIGGER_PAYLOADS = {
    "xss_basic": "<script>alert(1)</script>",
    "xss_img": "<img src=x onerror=alert(1)>",
    "sqli_basic": "' OR 1=1--",
    "sqli_union": "' UNION SELECT NULL,NULL--",
    "path_traversal": "../../../etc/passwd",
    "cmd_injection": "; cat /etc/passwd",
    "lfi": "....//....//....//etc/passwd",
    "rce": "${7*7}",
}

# WAF imza veritabanı
WAF_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "cloudflare": {
        "name": "Cloudflare",
        "headers": {
            "server": ["cloudflare"],
            "cf-ray": [".*"],
            "cf-cache-status": [".*"],
        },
        "cookies": ["__cfduid", "__cf_bm", "cf_clearance"],
        "body_patterns": [
            r"cloudflare",
            r"ray id:",
            r"attention required",
            r"error 1020",
        ],
    },
    "aws_waf": {
        "name": "AWS WAF",
        "headers": {
            "x-amzn-requestid": [".*"],
            "x-amz-cf-id": [".*"],
            "x-amz-id-2": [".*"],
        },
        "cookies": ["awsalb", "awsalbcors"],
        "body_patterns": [
            r"aws",
            r"amazon",
            r"request blocked",
        ],
    },
    "akamai": {
        "name": "Akamai",
        "headers": {
            "x-akamai-transformed": [".*"],
            "akamai-origin-hop": [".*"],
            "server": ["akamai", "akamaighost"],
        },
        "cookies": ["akamai_", "ak_bmsc", "bm_sv"],
        "body_patterns": [
            r"akamai",
            r"access denied",
            r"reference\s*#",
        ],
    },
    "imperva": {
        "name": "Imperva/Incapsula",
        "headers": {
            "x-iinfo": [".*"],
            "x-cdn": ["incapsula", "imperva"],
        },
        "cookies": ["visid_incap", "incap_ses", "nlbi_"],
        "body_patterns": [
            r"incapsula",
            r"imperva",
            r"request unsuccessful",
            r"incident id",
        ],
    },
    "f5_bigip": {
        "name": "F5 Big-IP ASM",
        "headers": {
            "x-cnection": [".*"],
            "server": ["bigip", "big-ip"],
        },
        "cookies": ["bigipserver", "ts", "f5_*"],
        "body_patterns": [
            r"f5 networks",
            r"big-ip",
            r"the requested url was rejected",
            r"support id:",
        ],
    },
    "modsecurity": {
        "name": "ModSecurity",
        "headers": {
            "server": ["mod_security", "modsecurity"],
        },
        "cookies": [],
        "body_patterns": [
            r"mod_security",
            r"modsecurity",
            r"not acceptable",
            r"rule id:",
            r"owasp",
        ],
    },
    "sucuri": {
        "name": "Sucuri",
        "headers": {
            "x-sucuri-id": [".*"],
            "x-sucuri-cache": [".*"],
            "server": ["sucuri"],
        },
        "cookies": ["sucuri_cloudproxy"],
        "body_patterns": [
            r"sucuri",
            r"cloudproxy",
            r"access denied - sucuri",
        ],
    },
    "barracuda": {
        "name": "Barracuda WAF",
        "headers": {
            "server": ["barracuda"],
        },
        "cookies": ["barra_counter_session"],
        "body_patterns": [
            r"barracuda",
            r"you are blocked",
        ],
    },
}


@dataclass
class WAFDetectionResult:
    """WAF tespit sonuçları için veri sınıfı."""
    detected: bool = False
    waf_name: str = "Unknown"
    confidence: str = "Low"
    detection_method: str = ""
    evidence: List[str] = field(default_factory=list)


@dataclass
class BypassResult:
    """Bypass deneme sonuçları için veri sınıfı."""
    technique: str = ""
    success: bool = False
    status_code: int = 0
    response_length: int = 0
    details: str = ""


@dataclass
class ScanResult:
    """Tam tarama sonuçları için veri sınıfı."""
    url: str = ""
    timestamp: str = ""
    waf_detection: Optional[WAFDetectionResult] = None
    baseline_status: int = 0
    provocation_results: List[Dict] = field(default_factory=list)
    bypass_results: List[BypassResult] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


# ============================================================================
# WAF TESPİT SINIFI
# ============================================================================

class WAFDetector:
    """HTTP yanıtlarını analiz ederek WAF tespit eder."""
    
    def __init__(self, timeout: int = 10, verify_ssl: bool = True):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        
    def _get_random_ua(self) -> str:
        """Rastgele User-Agent döndürür."""
        if UA_AVAILABLE:
            try:
                ua = UserAgent()
                return ua.random
            except Exception:
                pass
        import random
        return random.choice(DEFAULT_USER_AGENTS)
    
    def detect_by_headers(self, headers: Dict[str, str]) -> Tuple[Optional[str], List[str]]:
        """Yanıt başlıklarından WAF tespit eder."""
        detected_waf = None
        evidence = []
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        
        for waf_id, signature in WAF_SIGNATURES.items():
            for header_name, patterns in signature.get("headers", {}).items():
                if header_name in headers_lower:
                    for pattern in patterns:
                        if re.search(pattern, headers_lower[header_name], re.IGNORECASE):
                            detected_waf = signature["name"]
                            evidence.append(f"Header '{header_name}': {headers_lower[header_name]}")
                            
        return detected_waf, evidence
    
    def detect_by_cookies(self, cookies: Dict[str, str]) -> Tuple[Optional[str], List[str]]:
        """Cookie'lerden WAF tespit eder."""
        detected_waf = None
        evidence = []
        cookie_names = [name.lower() for name in cookies.keys()]
        
        for waf_id, signature in WAF_SIGNATURES.items():
            for waf_cookie in signature.get("cookies", []):
                for cookie_name in cookie_names:
                    if waf_cookie.lower() in cookie_name or cookie_name.startswith(waf_cookie.lower().rstrip("*")):
                        detected_waf = signature["name"]
                        evidence.append(f"Cookie: {cookie_name}")
                        
        return detected_waf, evidence
    
    def detect_by_body(self, body: str) -> Tuple[Optional[str], List[str]]:
        """Yanıt gövdesinden WAF tespit eder."""
        detected_waf = None
        evidence = []
        body_lower = body.lower()
        
        for waf_id, signature in WAF_SIGNATURES.items():
            for pattern in signature.get("body_patterns", []):
                if re.search(pattern, body_lower, re.IGNORECASE):
                    detected_waf = signature["name"]
                    evidence.append(f"Body pattern: '{pattern}'")
                    break
                    
        return detected_waf, evidence
    
    def detect(self, url: str) -> WAFDetectionResult:
        """Hedef URL üzerinde tam WAF tespiti yapar."""
        result = WAFDetectionResult()
        all_evidence = []
        detected_wafs = set()
        
        try:
            headers = {"User-Agent": self._get_random_ua()}
            response = self.session.get(
                url, 
                headers=headers, 
                timeout=self.timeout, 
                verify=self.verify_ssl,
                allow_redirects=True
            )
            
            # Header analizi
            waf_header, evidence_header = self.detect_by_headers(dict(response.headers))
            if waf_header:
                detected_wafs.add(waf_header)
                all_evidence.extend(evidence_header)
                
            # Cookie analizi
            waf_cookie, evidence_cookie = self.detect_by_cookies(dict(response.cookies))
            if waf_cookie:
                detected_wafs.add(waf_cookie)
                all_evidence.extend(evidence_cookie)
                
            # Body analizi
            waf_body, evidence_body = self.detect_by_body(response.text)
            if waf_body:
                detected_wafs.add(waf_body)
                all_evidence.extend(evidence_body)
                
            if detected_wafs:
                result.detected = True
                result.waf_name = ", ".join(detected_wafs)
                result.evidence = all_evidence
                
                # Güven seviyesi hesapla
                if len(all_evidence) >= 3:
                    result.confidence = "High"
                elif len(all_evidence) >= 2:
                    result.confidence = "Medium"
                else:
                    result.confidence = "Low"
                    
                if evidence_header:
                    result.detection_method = "Header Analizi"
                elif evidence_cookie:
                    result.detection_method = "Cookie Analizi"
                else:
                    result.detection_method = "Body Analizi"
                    
        except requests.exceptions.RequestException as e:
            result.evidence.append(f"Hata: {str(e)}")
            
        return result


# ============================================================================
# PAYLOAD TEST SINIFI
# ============================================================================

class PayloadTester:
    """Baseline ve tetikleyici payload'lar göndererek WAF davranışını test eder."""
    
    def __init__(self, timeout: int = 10, verify_ssl: bool = True):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        
    def _get_random_ua(self) -> str:
        """Rastgele User-Agent döndürür."""
        if UA_AVAILABLE:
            try:
                ua = UserAgent()
                return ua.random
            except Exception:
                pass
        import random
        return random.choice(DEFAULT_USER_AGENTS)
    
    def send_baseline(self, url: str) -> Dict[str, Any]:
        """Normal bir istek göndererek baseline oluşturur."""
        try:
            headers = {"User-Agent": self._get_random_ua()}
            response = self.session.get(
                url,
                headers=headers,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=True
            )
            
            return {
                "success": True,
                "status_code": response.status_code,
                "response_length": len(response.text),
                "response_time": response.elapsed.total_seconds(),
                "headers": dict(response.headers),
            }
            
        except requests.exceptions.RequestException as e:
            return {
                "success": False,
                "error": str(e),
                "status_code": 0,
                "response_length": 0,
            }
    
    def send_trigger_payload(
        self, 
        url: str, 
        payload_name: str, 
        payload: str,
        method: str = "GET"
    ) -> Dict[str, Any]:
        """WAF'ı tetiklemek için zararlı payload gönderir."""
        try:
            headers = {"User-Agent": self._get_random_ua()}
            
            if "?" in url:
                test_url = f"{url}&test={urllib.parse.quote(payload)}"
            else:
                test_url = f"{url}?test={urllib.parse.quote(payload)}"
            
            if method.upper() == "GET":
                response = self.session.get(
                    test_url,
                    headers=headers,
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                    allow_redirects=True
                )
            else:
                response = self.session.request(
                    method,
                    url,
                    headers=headers,
                    data={"test": payload},
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                    allow_redirects=True
                )
            
            blocked = False
            blocking_type = "None"
            
            if response.status_code in [403, 406, 429, 503]:
                blocked = True
                blocking_type = f"Status {response.status_code}"
            elif "captcha" in response.text.lower():
                blocked = True
                blocking_type = "CAPTCHA"
            elif "blocked" in response.text.lower() or "denied" in response.text.lower():
                blocked = True
                blocking_type = "Block Page"
                
            return {
                "payload_name": payload_name,
                "payload": payload,
                "success": True,
                "status_code": response.status_code,
                "response_length": len(response.text),
                "response_time": response.elapsed.total_seconds(),
                "blocked": blocked,
                "blocking_type": blocking_type,
            }
            
        except requests.exceptions.Timeout:
            return {
                "payload_name": payload_name,
                "payload": payload,
                "success": False,
                "blocked": True,
                "blocking_type": "Timeout/Drop",
                "error": "İstek zaman aşımına uğradı",
            }
        except requests.exceptions.RequestException as e:
            return {
                "payload_name": payload_name,
                "payload": payload,
                "success": False,
                "blocked": True,
                "blocking_type": "Bağlantı Hatası",
                "error": str(e),
            }
    
    def test_all_payloads(self, url: str, payloads: Optional[Dict[str, str]] = None) -> List[Dict]:
        """Tüm tetikleyici payload'ları test eder."""
        if payloads is None:
            payloads = TRIGGER_PAYLOADS
            
        results = []
        for name, payload in payloads.items():
            result = self.send_trigger_payload(url, name, payload)
            results.append(result)
            
        return results


# ============================================================================
# WAF BYPASS SINIFI
# ============================================================================

class WAFBypasser:
    """WAF bypass/atlatma tekniklerini uygular."""
    
    def __init__(self, timeout: int = 10, verify_ssl: bool = True):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        
    def _get_random_ua(self) -> str:
        """Rastgele User-Agent döndürür."""
        if UA_AVAILABLE:
            try:
                ua = UserAgent()
                return ua.random
            except Exception:
                pass
        import random
        return random.choice(DEFAULT_USER_AGENTS)
    
    # ========== ENCODING TEKNİKLERİ ==========
    
    def url_encode(self, payload: str) -> str:
        """Tek URL encoding."""
        return urllib.parse.quote(payload)
    
    def double_url_encode(self, payload: str) -> str:
        """Çift URL encoding."""
        return urllib.parse.quote(urllib.parse.quote(payload))
    
    def unicode_encode(self, payload: str) -> str:
        """Unicode encoding."""
        result = ""
        for char in payload:
            if char.isalpha():
                result += f"\\u{ord(char):04x}"
            else:
                result += char
        return result
    
    def html_entity_encode(self, payload: str) -> str:
        """HTML entity encoding."""
        result = ""
        for char in payload:
            if char.isalpha() or char in "<>'\"":
                result += f"&#{ord(char)};"
            else:
                result += char
        return result
    
    def mixed_case(self, payload: str) -> str:
        """Büyük/küçük harf karışımı."""
        result = ""
        for i, char in enumerate(payload):
            if i % 2 == 0:
                result += char.upper()
            else:
                result += char.lower()
        return result
    
    def get_encoded_payloads(self, payload: str) -> Dict[str, str]:
        """Tüm encoding varyasyonlarını üretir."""
        return {
            "original": payload,
            "url_encoded": self.url_encode(payload),
            "double_url_encoded": self.double_url_encode(payload),
            "unicode": self.unicode_encode(payload),
            "html_entity": self.html_entity_encode(payload),
            "mixed_case": self.mixed_case(payload),
        }
    
    # ========== HEADER MANÜPÜLASYONU ==========
    
    def get_bypass_headers(self, include_fake_ip: bool = True) -> List[Dict[str, str]]:
        """Bypass denemesi için header setleri oluşturur."""
        header_sets = []
        
        header_sets.append({
            "User-Agent": self._get_random_ua(),
        })
        
        header_sets.append({
            "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15",
        })
        
        header_sets.append({
            "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        })
        
        header_sets.append({
            "User-Agent": self._get_random_ua(),
            "Referer": "https://www.google.com/",
        })
        
        header_sets.append({
            "User-Agent": self._get_random_ua(),
            "Origin": "https://www.google.com",
        })
        
        if include_fake_ip:
            header_sets.append({
                "User-Agent": self._get_random_ua(),
                "X-Forwarded-For": "127.0.0.1",
            })
            
            header_sets.append({
                "User-Agent": self._get_random_ua(),
                "X-Real-IP": "10.0.0.1",
                "X-Forwarded-For": "10.0.0.1",
            })
            
            header_sets.append({
                "User-Agent": self._get_random_ua(),
                "X-Forwarded-For": "127.0.0.1, 192.168.1.1, 10.0.0.1",
                "X-Originating-IP": "127.0.0.1",
                "X-Remote-IP": "127.0.0.1",
                "X-Client-IP": "127.0.0.1",
            })
            
        return header_sets
    
    # ========== HTTP METHOD TESTİ ==========
    
    def test_http_methods(self, url: str, payload: str) -> List[BypassResult]:
        """Farklı HTTP method'larının WAF'ı atlayıp atlamadığını test eder."""
        methods = ["GET", "POST", "PUT", "PATCH", "OPTIONS", "HEAD"]
        results = []
        
        for method in methods:
            try:
                headers = {"User-Agent": self._get_random_ua()}
                
                if method in ["GET", "HEAD", "OPTIONS"]:
                    if "?" in url:
                        test_url = f"{url}&test={urllib.parse.quote(payload)}"
                    else:
                        test_url = f"{url}?test={urllib.parse.quote(payload)}"
                    response = self.session.request(
                        method,
                        test_url,
                        headers=headers,
                        timeout=self.timeout,
                        verify=self.verify_ssl,
                    )
                else:
                    response = self.session.request(
                        method,
                        url,
                        headers=headers,
                        data={"test": payload},
                        timeout=self.timeout,
                        verify=self.verify_ssl,
                    )
                
                success = response.status_code not in [403, 406, 429, 503]
                
                results.append(BypassResult(
                    technique=f"HTTP Method: {method}",
                    success=success,
                    status_code=response.status_code,
                    response_length=len(response.content),
                    details=f"Yanıt: {response.status_code}",
                ))
                
            except requests.exceptions.RequestException as e:
                results.append(BypassResult(
                    technique=f"HTTP Method: {method}",
                    success=False,
                    status_code=0,
                    response_length=0,
                    details=f"Hata: {str(e)}",
                ))
                
        return results
    
    def test_header_bypass(self, url: str, payload: str) -> List[BypassResult]:
        """Header manipülasyonu bypass tekniklerini test eder."""
        header_sets = self.get_bypass_headers()
        results = []
        
        for i, headers in enumerate(header_sets, 1):
            try:
                if "?" in url:
                    test_url = f"{url}&test={urllib.parse.quote(payload)}"
                else:
                    test_url = f"{url}?test={urllib.parse.quote(payload)}"
                    
                response = self.session.get(
                    test_url,
                    headers=headers,
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                )
                
                success = response.status_code not in [403, 406, 429, 503]
                
                technique_parts = []
                if "Googlebot" in headers.get("User-Agent", ""):
                    technique_parts.append("Googlebot UA")
                elif "iPhone" in headers.get("User-Agent", ""):
                    technique_parts.append("Mobile UA")
                if "X-Forwarded-For" in headers:
                    technique_parts.append("Fake IP")
                if "Referer" in headers:
                    technique_parts.append("Google Referer")
                if not technique_parts:
                    technique_parts.append(f"Header Set {i}")
                    
                results.append(BypassResult(
                    technique=f"Header: {', '.join(technique_parts)}",
                    success=success,
                    status_code=response.status_code,
                    response_length=len(response.content),
                    details=f"Yanıt: {response.status_code}",
                ))
                
            except requests.exceptions.RequestException as e:
                results.append(BypassResult(
                    technique=f"Header Set {i}",
                    success=False,
                    status_code=0,
                    response_length=0,
                    details=f"Hata: {str(e)}",
                ))
                
        return results
    
    def test_encoding_bypass(self, url: str, payload: str) -> List[BypassResult]:
        """Encoding tabanlı bypass tekniklerini test eder."""
        encoded_payloads = self.get_encoded_payloads(payload)
        results = []
        
        for encoding_name, encoded_payload in encoded_payloads.items():
            try:
                headers = {"User-Agent": self._get_random_ua()}
                
                if "?" in url:
                    test_url = f"{url}&test={encoded_payload}"
                else:
                    test_url = f"{url}?test={encoded_payload}"
                    
                response = self.session.get(
                    test_url,
                    headers=headers,
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                )
                
                success = response.status_code not in [403, 406, 429, 503]
                
                results.append(BypassResult(
                    technique=f"Encoding: {encoding_name}",
                    success=success,
                    status_code=response.status_code,
                    response_length=len(response.content),
                    details=f"Yanıt: {response.status_code}",
                ))
                
            except requests.exceptions.RequestException as e:
                results.append(BypassResult(
                    technique=f"Encoding: {encoding_name}",
                    success=False,
                    status_code=0,
                    response_length=0,
                    details=f"Hata: {str(e)}",
                ))
                
        return results


# ============================================================================
# ANA GHOST-WAF SINIFI
# ============================================================================

class GhostWAF:
    """Ghost-WAF aracının ana orkestratörü."""
    
    def __init__(
        self,
        url: str,
        threads: int = 5,
        timeout: int = 10,
        verify_ssl: bool = True,
        output_file: Optional[str] = None,
        verbose: bool = False,
        test_bypass: bool = True,
    ):
        self.url = url
        self.threads = threads
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.output_file = output_file
        self.verbose = verbose
        self.test_bypass = test_bypass
        
        self.detector = WAFDetector(timeout=timeout, verify_ssl=verify_ssl)
        self.tester = PayloadTester(timeout=timeout, verify_ssl=verify_ssl)
        self.bypasser = WAFBypasser(timeout=timeout, verify_ssl=verify_ssl)
        
        self.results = ScanResult(url=url)
        
    def _print_banner(self) -> None:
        """Ghost-WAF banner'ını gösterir."""
        console.print(Panel(
            Text(BANNER, style="bold cyan"),
            border_style="cyan",
            box=box.DOUBLE,
        ))
        console.print(f"[dim]Versiyon {VERSION} | Geliştirici: {AUTHOR} | Ghost Security Suite[/dim]\n")
        
    def _print_target_info(self) -> None:
        """Hedef bilgilerini gösterir."""
        table = Table(show_header=False, box=box.ROUNDED, border_style="blue")
        table.add_column("Anahtar", style="cyan")
        table.add_column("Değer", style="white")
        
        table.add_row("Hedef URL", self.url)
        table.add_row("Thread Sayısı", str(self.threads))
        table.add_row("Timeout", f"{self.timeout}s")
        table.add_row("SSL Doğrulama", str(self.verify_ssl))
        
        console.print(Panel(table, title="[bold blue]⚡ Tarama Yapılandırması", border_style="blue"))
        console.print()
        
    def run_detection(self) -> WAFDetectionResult:
        """WAF tespit fazını çalıştırır."""
        console.print("[bold yellow]🔍 Faz 1: WAF Tespiti[/bold yellow]")
        console.print()
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
        ) as progress:
            progress.add_task("Hedef WAF imzaları için analiz ediliyor...", total=None)
            result = self.detector.detect(self.url)
            
        if result.detected:
            console.print(f"[bold green]✓ WAF Tespit Edildi: {result.waf_name}[/bold green]")
            console.print(f"  [cyan]Güven:[/cyan] {result.confidence}")
            console.print(f"  [cyan]Yöntem:[/cyan] {result.detection_method}")
            
            if result.evidence and self.verbose:
                console.print("  [cyan]Kanıtlar:[/cyan]")
                for ev in result.evidence:
                    console.print(f"    • {ev}")
        else:
            console.print("[bold yellow]⚠ WAF tespit edilemedi (veya WAF gizli)[/bold yellow]")
            
        console.print()
        return result
    
    def run_provocation(self) -> Tuple[Dict, List[Dict]]:
        """Payload provokasyon fazını çalıştırır."""
        console.print("[bold yellow]🎯 Faz 2: Payload Provokasyonu[/bold yellow]")
        console.print()
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
        ) as progress:
            progress.add_task("Baseline isteği gönderiliyor...", total=None)
            baseline = self.tester.send_baseline(self.url)
            
        console.print(f"[cyan]Baseline Durumu:[/cyan] {baseline.get('status_code', 'N/A')}")
        console.print()
        
        provocation_results = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
        ) as progress:
            task = progress.add_task(
                "Tetikleyici payload'lar test ediliyor...", 
                total=len(TRIGGER_PAYLOADS)
            )
            
            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {
                    executor.submit(
                        self.tester.send_trigger_payload, 
                        self.url, 
                        name, 
                        payload
                    ): name
                    for name, payload in TRIGGER_PAYLOADS.items()
                }
                
                for future in as_completed(futures):
                    result = future.result()
                    provocation_results.append(result)
                    progress.advance(task)
                    
        table = Table(title="Payload Provokasyon Sonuçları", box=box.ROUNDED)
        table.add_column("Payload", style="cyan")
        table.add_column("Durum", justify="center")
        table.add_column("Engellendi", justify="center")
        table.add_column("Tip", style="yellow")
        
        for result in provocation_results:
            blocked_icon = "[red]✓[/red]" if result.get("blocked") else "[green]✗[/green]"
            table.add_row(
                result.get("payload_name", "Unknown"),
                str(result.get("status_code", "N/A")),
                blocked_icon,
                result.get("blocking_type", "None"),
            )
            
        console.print(table)
        console.print()
        
        return baseline, provocation_results
    
    def run_bypass_tests(self, payload: str = "<script>alert(1)</script>") -> List[BypassResult]:
        """Bypass test fazını çalıştırır."""
        console.print("[bold yellow]🔓 Faz 3: Bypass Testleri[/bold yellow]")
        console.print()
        
        all_results = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
        ) as progress:
            
            task1 = progress.add_task("HTTP method'ları test ediliyor...", total=6)
            method_results = self.bypasser.test_http_methods(self.url, payload)
            all_results.extend(method_results)
            progress.update(task1, completed=6)
            
            header_sets = self.bypasser.get_bypass_headers()
            task2 = progress.add_task("Header manipülasyonu test ediliyor...", total=len(header_sets))
            header_results = self.bypasser.test_header_bypass(self.url, payload)
            all_results.extend(header_results)
            progress.update(task2, completed=len(header_sets))
            
            encodings = self.bypasser.get_encoded_payloads(payload)
            task3 = progress.add_task("Encoding bypass'ları test ediliyor...", total=len(encodings))
            encoding_results = self.bypasser.test_encoding_bypass(self.url, payload)
            all_results.extend(encoding_results)
            progress.update(task3, completed=len(encodings))
            
        table = Table(title="Bypass Test Sonuçları", box=box.ROUNDED)
        table.add_column("Teknik", style="cyan")
        table.add_column("Durum", justify="center")
        table.add_column("Başarı", justify="center")
        table.add_column("Detay", style="dim")
        
        for result in all_results:
            success_icon = "[green]✓ BYPASS[/green]" if result.success else "[red]✗ ENGELLENDİ[/red]"
            table.add_row(
                result.technique,
                str(result.status_code),
                success_icon,
                result.details,
            )
            
        console.print(table)
        console.print()
        
        successful = [r for r in all_results if r.success]
        if successful:
            console.print(f"[bold green]✓ {len(successful)} potansiyel bypass bulundu![/bold green]")
            for r in successful:
                console.print(f"  • {r.technique}")
        else:
            console.print("[bold red]✗ Test edilen tekniklerle bypass bulunamadı[/bold red]")
            
        console.print()
        return all_results
    
    def run(self) -> ScanResult:
        """Tam Ghost-WAF taramasını çalıştırır."""
        self._print_banner()
        self._print_target_info()
        
        self.results.timestamp = datetime.now().isoformat()
        
        try:
            self.results.waf_detection = self.run_detection()
            
            baseline, provocation = self.run_provocation()
            self.results.baseline_status = baseline.get("status_code", 0)
            self.results.provocation_results = provocation
            
            if self.test_bypass:
                self.results.bypass_results = self.run_bypass_tests()
                
        except KeyboardInterrupt:
            console.print("\n[bold red]⚠ Tarama kullanıcı tarafından durduruldu[/bold red]")
        except Exception as e:
            self.results.errors.append(str(e))
            console.print(f"[bold red]Hata: {e}[/bold red]")
            
        return self.results
    
    def save_results(self) -> None:
        """Sonuçları JSON ve TXT dosyalarına kaydeder."""
        if not self.output_file:
            return
            
        data = {
            "url": self.results.url,
            "timestamp": self.results.timestamp,
            "author": AUTHOR,
            "waf_detection": {
                "detected": self.results.waf_detection.detected if self.results.waf_detection else False,
                "waf_name": self.results.waf_detection.waf_name if self.results.waf_detection else "Unknown",
                "confidence": self.results.waf_detection.confidence if self.results.waf_detection else "N/A",
                "detection_method": self.results.waf_detection.detection_method if self.results.waf_detection else "",
                "evidence": self.results.waf_detection.evidence if self.results.waf_detection else [],
            },
            "baseline_status": self.results.baseline_status,
            "provocation_results": self.results.provocation_results,
            "bypass_results": [
                {
                    "technique": r.technique,
                    "success": r.success,
                    "status_code": r.status_code,
                    "details": r.details,
                }
                for r in self.results.bypass_results
            ],
            "errors": self.results.errors,
        }
        
        json_file = f"{self.output_file}.json"
        with open(json_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        console.print(f"[green]✓ JSON sonuçları kaydedildi: {json_file}[/green]")
        
        txt_file = f"{self.output_file}.txt"
        with open(txt_file, "w", encoding="utf-8") as f:
            f.write("=" * 60 + "\n")
            f.write("GHOST-WAF TARAMA RAPORU\n")
            f.write(f"Geliştirici: {AUTHOR}\n")
            f.write("=" * 60 + "\n\n")
            
            f.write(f"Hedef URL: {self.results.url}\n")
            f.write(f"Tarama Zamanı: {self.results.timestamp}\n\n")
            
            f.write("-" * 40 + "\n")
            f.write("WAF TESPİTİ\n")
            f.write("-" * 40 + "\n")
            
            if self.results.waf_detection and self.results.waf_detection.detected:
                f.write(f"WAF Tespit Edildi: {self.results.waf_detection.waf_name}\n")
                f.write(f"Güven: {self.results.waf_detection.confidence}\n")
                f.write(f"Yöntem: {self.results.waf_detection.detection_method}\n")
            else:
                f.write("WAF tespit edilemedi\n")
                
            f.write("\n")
            f.write("-" * 40 + "\n")
            f.write("PROVOKASYON SONUÇLARI\n")
            f.write("-" * 40 + "\n")
            
            for result in self.results.provocation_results:
                blocked = "ENGELLENDİ" if result.get("blocked") else "GEÇTİ"
                f.write(f"{result.get('payload_name')}: {blocked} ({result.get('blocking_type')})\n")
                
            f.write("\n")
            f.write("-" * 40 + "\n")
            f.write("BYPASS SONUÇLARI\n")
            f.write("-" * 40 + "\n")
            
            for result in self.results.bypass_results:
                status = "BAŞARILI" if result.success else "BAŞARISIZ"
                f.write(f"{result.technique}: {status}\n")
                
        console.print(f"[green]✓ TXT raporu kaydedildi: {txt_file}[/green]")


# ============================================================================
# CLI ARAYÜZÜ
# ============================================================================

def create_parser() -> argparse.ArgumentParser:
    """CLI için argument parser oluşturur."""
    parser = argparse.ArgumentParser(
        prog="ghost-waf",
        description="Ghost-WAF - Web Application Firewall Tespit & Bypass Aracı",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Örnekler:
  ghost_waf.py -u https://example.com
  ghost_waf.py -u https://example.com -t 10 --no-bypass
  ghost_waf.py -u https://example.com -o sonuclar --verbose

Ghost Security Suite | Geliştirici: {AUTHOR}
        """,
    )
    
    parser.add_argument(
        "-u", "--url",
        type=str,
        required=True,
        help="Taranacak hedef URL",
    )
    
    parser.add_argument(
        "-t", "--threads",
        type=int,
        default=5,
        help="Eşzamanlı thread sayısı (varsayılan: 5)",
    )
    
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="İstek zaman aşımı saniye cinsinden (varsayılan: 10)",
    )
    
    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Çıktı dosya adı (.json ve .txt oluşturulur)",
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Ayrıntılı çıktı göster",
    )
    
    parser.add_argument(
        "--no-bypass",
        action="store_true",
        help="Bypass test fazını atla",
    )
    
    parser.add_argument(
        "--no-ssl-verify",
        action="store_true",
        help="SSL sertifika doğrulamasını devre dışı bırak",
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version=f"Ghost-WAF v{VERSION} | Geliştirici: {AUTHOR}",
    )
    
    return parser


def main() -> None:
    """Ghost-WAF ana giriş noktası."""
    parser = create_parser()
    args = parser.parse_args()
    
    if not args.url.startswith(("http://", "https://")):
        console.print("[bold red]Hata: URL http:// veya https:// ile başlamalıdır[/bold red]")
        sys.exit(1)
        
    scanner = GhostWAF(
        url=args.url,
        threads=args.threads,
        timeout=args.timeout,
        verify_ssl=not args.no_ssl_verify,
        output_file=args.output,
        verbose=args.verbose,
        test_bypass=not args.no_bypass,
    )
    
    try:
        results = scanner.run()
        
        if args.output:
            scanner.save_results()
            
        console.print()
        console.print(Panel(
            "[bold green]✅ Tarama Tamamlandı![/bold green]",
            border_style="green",
        ))
        
    except KeyboardInterrupt:
        console.print("\n[bold red]Tarama kullanıcı tarafından iptal edildi[/bold red]")
        sys.exit(1)


if __name__ == "__main__":
    main()
