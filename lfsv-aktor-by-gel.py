#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CYBER SCURITY BY GEL
Web vulnerability checker untuk audit keamanan pada target yang berizin.

Runs on: Linux, Windows CMD/PowerShell, Termux (Python 3)
No external dependencies (standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib import error, parse, request

VERSION = "2.1.0"
TOOL_NAME = "CYBER SCURITY BY GEL"

# Benign markers (bukan payload eksploitasi / tidak mengeksekusi JS / tidak mengubah data)
REFLECTION_TOKEN = "CSBG_REFLECT_7f3a9c"
XSS_HTML_MARKER = "<b>CSBG_XSS_MARK</b>"
XSS_ATTR_MARKER = 'CSBG"XSSATTR'
SQLI_PROBE_SUFFIX = "'"

DB_ERROR_INDICATORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query()",
    "mysql_fetch",
    "mysqli_",
    "sqlstate[",
    "sqlite/jdbcdriver",
    "ora-01756",
    "syntax error at or near",
    "microsoft ole db provider",
    "odbc sql server driver",
    "supplied argument is not a valid mysql",
    "postgresql query failed",
]

VERBOSE_ERROR_INDICATORS = [
    "traceback (most recent call last)",
    "stack trace:",
    "fatal error:",
    "warning: include(",
    "warning: mysql_",
    "php parse error",
    "uncaught exception",
    "exception in thread",
    "at system.",
    "django debug",
    "flask debug",
    "laravel",
    "sqlstate[",
]

SENSITIVE_PATHS = [
    "/.env",
    "/.env.production",
    "/.git/config",
    "/.git/HEAD",
    "/.svn/entries",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/database.sql",
    "/dump.sql",
    "/phpinfo.php",
    "/info.php",
    "/server-status",
    "/server-info",
    "/.DS_Store",
    "/web.config",
    "/config.php.bak",
    "/index.php.bak",
    "/.htaccess",
    "/robots.txt",
    "/sitemap.xml",
    "/crossdomain.xml",
    "/.well-known/security.txt",
]

ADMIN_ENDPOINTS = [
    "/admin",
    "/administrator",
    "/phpmyadmin",
    "/wp-admin",
    "/wp-login.php",
    "/manager/html",
    "/actuator/env",
    "/actuator/health",
    "/swagger.json",
    "/api-docs",
    "/graphql",
    "/debug/pprof/",
    "/telescope",
    "/_profiler",
    "/console",
]

REDIRECT_PARAMS = {"url", "redirect", "next", "return", "to", "dest", "target", "r", "goto", "redirect_uri"}

SECURITY_HEADERS = {
    "strict-transport-security": {
        "label": "Strict-Transport-Security (HSTS)",
        "severity": "HIGH",
        "why": "Membantu memaksa HTTPS dan mencegah downgrade/SSL-stripping.",
    },
    "content-security-policy": {
        "label": "Content-Security-Policy (CSP)",
        "severity": "HIGH",
        "why": "Membantu mitigasi XSS dan injeksi konten.",
    },
    "x-frame-options": {
        "label": "X-Frame-Options",
        "severity": "MEDIUM",
        "why": "Membantu mitigasi clickjacking.",
    },
    "x-content-type-options": {
        "label": "X-Content-Type-Options",
        "severity": "MEDIUM",
        "why": "Mencegah MIME-sniffing.",
    },
    "referrer-policy": {
        "label": "Referrer-Policy",
        "severity": "LOW",
        "why": "Mengontrol kebocoran referrer ke situs lain.",
    },
    "permissions-policy": {
        "label": "Permissions-Policy",
        "severity": "LOW",
        "why": "Membatasi akses fitur browser yang berkuasa.",
    },
    "cross-origin-opener-policy": {
        "label": "Cross-Origin-Opener-Policy",
        "severity": "LOW",
        "why": "Mengisolasi browsing context dari serangan lintas origin.",
    },
    "cross-origin-resource-policy": {
        "label": "Cross-Origin-Resource-Policy",
        "severity": "LOW",
        "why": "Mengontrol origin yang boleh memuat resource.",
    },
}


def supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


COLOR = supports_color()


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def green(text: str) -> str:
    return c(text, "32")


def red(text: str) -> str:
    return c(text, "31")


def yellow(text: str) -> str:
    return c(text, "33")


def cyan(text: str) -> str:
    return c(text, "36")


def bold(text: str) -> str:
    return c(text, "1")


def banner() -> str:
    line = "=" * 72
    art = r"""
   ____ _____ _   _ ____   ___  ___  _   _  _____ ____  
  / ___| ____| \ | / ___| / _ \/ _ \| \ | |/ ____|  _ \ 
 | |   |  _| |  \| \___ \| | | | | | |  \| | |    | |_) |
 | |___| |___| |\  |___) | |_| | |_| | |\  | |____|  _ < 
  \____|_____|_| \_|____/ \___/\___/|_| \_|\_____|_| \_\
"""
    return "\n".join(
        [
            cyan(line),
            cyan(art),
            bold(TOOL_NAME),
            f"Version: {VERSION}",
            yellow("Web vulnerability checker | ONLY for sites/systems you own or have permission to test."),
            cyan(line),
        ]
    )


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("URL kosong.")
    if not (parse.urlparse(raw).scheme in ("http", "https") and "://" in raw):
        raw = "http://" + raw
    parsed = parse.urlparse(raw)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("URL tidak valid. Contoh: https://example.com")
    return parse.urlunparse(parsed._replace(path=parsed.path or "/", params="", fragment=""))


def make_request(
    url: str,
    method: str = "GET",
    timeout: int = 8,
    headers: Optional[Dict[str, str]] = None,
    allow_redirects: bool = True,
) -> Tuple[Optional[Any], Optional[str]]:
    hdrs = {
        "User-Agent": f"CyberScurityByGel/{VERSION} (+authorized-security-audit)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    if headers:
        hdrs.update(headers)
    req = request.Request(url, headers=hdrs, method=method.upper())
    ctx = ssl.create_default_context()
    if not allow_redirects:

        class NoRedirect(request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
                return None

        opener = request.build_opener(NoRedirect, request.HTTPSHandler(context=ctx))
    else:
        opener = request.build_opener(request.HTTPSHandler(context=ctx))

    try:
        return opener.open(req, timeout=timeout), None
    except error.HTTPError as e:
        return e, None
    except error.URLError as e:
        return None, f"URL error: {e.reason}"
    except socket.timeout:
        return None, "Timeout"
    except Exception as e:
        return None, f"Error: {e}"


def read_body(resp: Any, limit: int = 200_000) -> str:
    try:
        raw = resp.read(limit)
        charset = "utf-8"
        try:
            charset = resp.headers.get_content_charset() or "utf-8"
        except Exception:
            pass
        return raw.decode(charset, errors="replace")
    except Exception:
        return ""


def get_status(resp: Any) -> Optional[int]:
    return getattr(resp, "status", None) or getattr(resp, "code", None)


def close_resp(resp: Optional[Any]) -> None:
    if resp is not None:
        try:
            resp.close()
        except Exception:
            pass


def add_finding(
    findings: List[Dict[str, Any]],
    severity: str,
    category: str,
    title: str,
    evidence: str,
    recommendation: str,
) -> None:
    findings.append(
        {
            "severity": severity.upper(),
            "category": category,
            "title": title,
            "evidence": evidence,
            "recommendation": recommendation,
        }
    )


def summarize(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        s = f.get("severity", "INFO").upper()
        counts[s] = counts.get(s, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# BASIC / CONFIGURATION CHECKS
# ---------------------------------------------------------------------------

def check_security_headers(headers: Dict[str, str], findings: List[Dict[str, Any]], is_https: bool) -> List[Dict[str, Any]]:
    results = []
    lower = {k.lower(): v for k, v in headers.items()}
    for key, meta in SECURITY_HEADERS.items():
        if key == "strict-transport-security" and not is_https:
            results.append({"header": meta["label"], "status": "SKIP", "value": "", "note": "HTTPS belum aktif."})
            continue
        if key in lower:
            results.append({"header": meta["label"], "status": "PRESENT", "value": lower[key][:200], "note": ""})
        else:
            results.append({"header": meta["label"], "status": "MISSING", "value": "", "note": meta["why"]})
            add_finding(
                findings, "MEDIUM" if meta["severity"] == "HIGH" else meta["severity"], "Headers",
                f"Missing security header: {meta['label']}",
                f"Header '{key}' tidak ditemukan.",
                f"Tambahkan {meta['label']}. {meta['why']}",
            )
    return results


def check_info_disclosure(headers: Dict[str, str], findings: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    results = []
    lower = {k.lower(): v for k, v in headers.items()}
    for h in ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-runtime"]:
        if h in lower and lower[h].strip():
            val = lower[h].strip()
            results.append({"header": h, "value": val})
            add_finding(
                findings, "LOW", "Info Disclosure",
                f"Versi teknologi terekspos: {h}",
                f"Header '{h}': {val}",
                "Sembunyikan/minimalkan versi server atau framework.",
            )
    return results


def check_cookies(headers: Dict[str, str], findings: List[Dict[str, Any]], is_https: bool) -> List[Dict[str, Any]]:
    cookies = []
    try:
        raw_cookies = headers.get_all("Set-Cookie")  # type: ignore[attr-defined]
    except Exception:
        sc = headers.get("Set-Cookie")
        raw_cookies = [sc] if sc else []
    for raw in raw_cookies or []:
        item = {"cookie": raw.split(";", 1)[0].strip(), "issues": []}
        low = raw.lower()
        if "httponly" not in low:
            item["issues"].append("Missing HttpOnly")
        if is_https and "secure" not in low:
            item["issues"].append("Missing Secure")
        if "samesite=" not in low:
            item["issues"].append("Missing SameSite")
        cookies.append(item)
        if item["issues"]:
            add_finding(
                findings, "MEDIUM", "Cookie",
                f"Cookie flags lemah: {item['cookie']}",
                f"Tidak ada: {', '.join(item['issues'])}.",
                "Gunakan HttpOnly, Secure (HTTPS), dan SameSite pada cookie sensitif.",
            )
    return cookies


def check_https(url: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    parsed = parse.urlparse(url)
    result: Dict[str, Any] = {"https_reachable": False, "http_redirects_to_https": None, "note": ""}
    host, path = parsed.netloc, parsed.path or "/"

    https_url = parse.urlunparse(("https", host, path, "", parsed.query, ""))
    resp, err = make_request(https_url, method="HEAD", timeout=timeout)
    result["https_reachable"] = resp is not None
    if resp is None:
        result["note"] = f"HTTPS check: {err}"
    close_resp(resp)

    http_url = parse.urlunparse(("http", host, path, "", parsed.query, ""))
    resp2, err2 = make_request(http_url, method="HEAD", timeout=timeout, allow_redirects=False)
    if resp2 is not None:
        code = get_status(resp2)
        loc = ""
        try:
            loc = resp2.headers.get("Location", "")
        except Exception:
            pass
        result["http_redirects_to_https"] = bool(code in (301, 302, 307, 308) and loc.lower().startswith("https://"))
        close_resp(resp2)
    else:
        if not result["note"]:
            result["note"] = f"HTTP check: {err2}"

    if parsed.scheme != "https":
        add_finding(findings, "HIGH", "Transport", "Target tidak memakai HTTPS",
                    f"Skema URL: {parsed.scheme}", "Aktifkan HTTPS dengan sertifikat valid.")
    elif result["http_redirects_to_https"] is False:
        add_finding(findings, "MEDIUM", "Transport", "HTTP tidak redirect ke HTTPS",
                    "Tidak ditemukan redirect permanen HTTP -> HTTPS.",
                    "Tambahkan redirect 301 dari HTTP ke HTTPS.")
    return result


def check_tls(host: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    hostname = host.split(":")[0]
    result: Dict[str, Any] = {"tls_version": None, "not_after": None, "days_left": None, "note": ""}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                result["tls_version"] = ssock.version()
                cert = ssock.getpeercert()
        if cert and cert.get("notAfter"):
            expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            result["not_after"] = cert["notAfter"]
            result["days_left"] = days
            if days < 0:
                add_finding(findings, "HIGH", "TLS", "Sertifikat SSL/TLS sudah kedaluwarsa",
                            f"notAfter: {cert['notAfter']}", "Perbarui sertifikat segera.")
            elif days < 30:
                add_finding(findings, "MEDIUM", "TLS", "Sertifikat SSL/TLS segera kedaluwarsa",
                            f"Sisa {days} hari (notAfter: {cert['notAfter']}).", "Perbarui sertifikat sebelum kedaluwarsa.")
        ver = result["tls_version"] or ""
        if ver and ver not in ("TLSv1.2", "TLSv1.3"):
            add_finding(findings, "HIGH", "TLS", f"Versi TLS lemah: {ver}",
                        f"Server menggunakan {ver}.", "Nonaktifkan TLS < 1.2; gunakan TLS 1.2/1.3.")
    except Exception as e:
        result["note"] = f"TLS check: {e}"
    return result


def check_http_methods(url: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    resp, err = make_request(url, method="OPTIONS", timeout=timeout)
    result: Dict[str, Any] = {"allow": "", "note": ""}
    if resp is None:
        result["note"] = f"OPTIONS gagal: {err}"
        return result
    try:
        allow = resp.headers.get("Allow", "") or resp.headers.get("Public", "")
        result["allow"] = allow
        risky = [m for m in ["PUT", "DELETE", "TRACE", "CONNECT"] if m in allow.upper()]
        if risky:
            add_finding(findings, "MEDIUM", "HTTP Methods", "Method HTTP berisiko aktif",
                        f"Allow: {allow}", f"Nonaktifkan {', '.join(risky)} bila tidak digunakan.")
        elif not allow:
            result["note"] = "Header Allow/Public tidak ditemukan."
    finally:
        close_resp(resp)
    return result


def check_cors(headers: Dict[str, str], url: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    lower = {k.lower(): v for k, v in headers.items()}
    acao = lower.get("access-control-allow-origin", "")
    acac = lower.get("access-control-allow-credentials", "").lower()
    result: Dict[str, Any] = {"acao": acao, "acac": acac, "origin_echo": None, "note": ""}

    if acao == "*" and acac == "true":
        add_finding(findings, "HIGH", "CORS", "CORS wildcard dengan credentials",
                    "Access-Control-Allow-Origin: * dan Access-Control-Allow-Credentials: true.",
                    "Jangan kombinasikan wildcard origin dengan credentials; gunakan whitelist origin eksplisit.")
    elif acao == "*":
        add_finding(findings, "LOW", "CORS", "CORS membuka semua origin",
                    "Access-Control-Allow-Origin: *", "Batasi origin jika resource bersifat sensitif.")

    # Uji apakah origin asal sembarang di-echo kembali (hanya header Origin, aman)
    probe_origin = "https://csbg-check.example"
    resp, err = make_request(url, timeout=timeout, headers={"Origin": probe_origin})
    if resp is not None:
        try:
            echoed = resp.headers.get("Access-Control-Allow-Origin", "")
            result["origin_echo"] = echoed
            if echoed == probe_origin and acac == "true":
                add_finding(findings, "HIGH", "CORS", "CORS meng-echo Origin sembarang + credentials",
                            f"Origin {probe_origin} di-echo pada Access-Control-Allow-Origin dengan credentials=true.",
                            "Validasi Origin terhadap whitelist ketat; jangan meng-echo Origin user secara langsung.")
            elif echoed == probe_origin:
                add_finding(findings, "MEDIUM", "CORS", "CORS meng-echo Origin sembarang",
                            f"Origin {probe_origin} di-echo pada Access-Control-Allow-Origin.",
                            "Gunakan whitelist origin yang tetap, bukan refleksi dinamis.")
        finally:
            close_resp(resp)
    else:
        result["note"] = f"Origin probe gagal: {err}"
    return result


def is_not_found_page(body: str, content_type: str) -> bool:
    low = body.lower()
    if ("not found" in low or "404" in low or "tidak ditemukan" in low) and "html" in content_type.lower():
        return True
    return False


def check_paths(
    base_url: str,
    paths: List[str],
    findings: List[Dict[str, Any]],
    timeout: int,
    category: str,
    high_risk: Tuple[str, ...] = (),
) -> List[Dict[str, Any]]:
    parsed = parse.urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    results = []
    for p in paths:
        url = base + p
        resp, err = make_request(url, method="GET", timeout=timeout, allow_redirects=False)
        if resp is None:
            results.append({"path": p, "status": "ERROR", "code": None, "detail": err or "unknown"})
            continue
        code = get_status(resp)
        body = read_body(resp, limit=4096)
        ct = ""
        try:
            ct = resp.headers.get("Content-Type", "")
        except Exception:
            pass
        close_resp(resp)

        interesting = code == 200 and len(body) > 0 and not is_not_found_page(body, ct)
        results.append(
            {
                "path": p,
                "status": "FOUND" if interesting else "OK",
                "code": code,
                "length": len(body),
                "detail": "Dapat diakses (200)." if interesting else ("Akses dibatasi" if code in (401, 403) else "-"),
            }
        )
        if interesting:
            add_finding(
                findings, "HIGH" if p in high_risk else "MEDIUM", category,
                f"Endpoint/file terekspos: {p}",
                f"{url} -> HTTP {code}, content-type: {ct}",
                "Batasi akses, hapus dari web root, atau tambahkan autentikasi/control akses.",
            )
    return results


def check_directory_listing(body: str, findings: List[Dict[str, Any]]) -> bool:
    low = body.lower()
    found = "index of /" in low or "<title>index of" in low or "directory listing" in low
    if found:
        add_finding(findings, "MEDIUM", "Directory Listing", "Directory listing aktif",
                    "Halaman response utama mengandung indikator daftar direktori.",
                    "Nonaktifkan directory listing (Options -Indexes / autoindex off).")
    return found


def check_verbose_errors(body: str, findings: List[Dict[str, Any]]) -> List[str]:
    low = body.lower()
    found = [ind for ind in VERBOSE_ERROR_INDICATORS if ind in low]
    if found:
        add_finding(findings, "HIGH", "Error Handling", "Debug/stack trace terekspos",
                    f"Indikator pada response: {', '.join(found[:5])}",
                    "Nonaktifkan debug mode di produksi dan tampilkan pesan error generik ke user.")
    return found


# ---------------------------------------------------------------------------
# VULNERABILITY CHECKS: SQL INJECTION, XSS, OPEN REDIRECT
# ---------------------------------------------------------------------------

def param_url(parsed: Any, params: Dict[str, List[str]]) -> str:
    return parse.urlunparse(parsed._replace(query=parse.urlencode(params, doseq=True)))


def active_sqli_check(url: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    """
    Deteksi SQLi read-only pada parameter GET:
    - error-based: memicu error sintaks SQL dengan tanda kutip tunggal
    - boolean-based: membandingkan respons ' AND '1'='1 vs ' AND '1'='2
    Tidak mengirim UNION/SELECT INTO/file write/eksfiltrasi data.
    """
    parsed = parse.urlparse(url)
    qs = parse.parse_qs(parsed.query, keep_blank_values=True)
    result: Dict[str, Any] = {"tested": False, "params_checked": [], "findings_detail": [], "note": ""}
    if not qs:
        result["note"] = "Tidak ada parameter GET untuk diuji SQLi."
        return result

    for key in list(qs.keys())[:8]:
        original = qs[key][0] if qs[key] else ""
        base_params = {k: v[:] for k, v in qs.items()}
        base_resp, _ = make_request(param_url(parsed, base_params), timeout=timeout)
        if base_resp is None:
            continue
        base_code = get_status(base_resp)
        base_body = read_body(base_resp)
        close_resp(base_resp)
        result["tested"] = True
        result["params_checked"].append(key)

        # 1) Error-based probe (tanda kutip tunggal)
        q_params = {k: v[:] for k, v in qs.items()}
        q_params[key] = [original + SQLI_PROBE_SUFFIX]
        q_resp, _ = make_request(param_url(parsed, q_params), timeout=timeout)
        if q_resp is not None:
            q_body = read_body(q_resp)
            q_code = get_status(q_resp)
            close_resp(q_resp)
            db_hits = [ind for ind in DB_ERROR_INDICATORS if ind in q_body.lower()]
            if db_hits:
                result["findings_detail"].append({"param": key, "type": "error-based", "indicators": db_hits})
                add_finding(
                    findings, "HIGH", "SQL Injection",
                    f"Kemungkinan SQL Injection (error-based) pada parameter '{key}'",
                    f"Probe kutip tunggal menghasilkan error DB: {', '.join(db_hits[:4])} (HTTP {q_code}).",
                    "Gunakan prepared statements / parameterized query, hindari konkatenasi SQL, dan sembunyikan error DB.",
                )
                continue

        # 2) Boolean-based comparison (read-only)
        t_params = {k: v[:] for k, v in qs.items()}
        t_params[key] = [original + "' AND '1'='1"]
        f_params = {k: v[:] for k, v in qs.items()}
        f_params[key] = [original + "' AND '1'='2"]

        t_resp, _ = make_request(param_url(parsed, t_params), timeout=timeout)
        f_resp, _ = make_request(param_url(parsed, f_params), timeout=timeout)
        if t_resp is None or f_resp is None:
            close_resp(t_resp)
            close_resp(f_resp)
            continue
        t_body, f_body = read_body(t_resp), read_body(f_resp)
        t_code, f_code = get_status(t_resp), get_status(f_resp)
        close_resp(t_resp)
        close_resp(f_resp)

        t_hash = hashlib.sha256(t_body.encode("utf-8", "replace")).hexdigest()
        f_hash = hashlib.sha256(f_body.encode("utf-8", "replace")).hexdigest()
        base_len = max(len(base_body), 1)
        true_close = abs(len(t_body) - base_len) / base_len < 0.15
        diff_significant = t_hash != f_hash and abs(len(t_body) - len(f_body)) / max(len(t_body), len(f_body), 1) > 0.10

        if base_code == t_code == f_code == 200 and true_close and diff_significant:
            result["findings_detail"].append({"param": key, "type": "boolean-based"})
            add_finding(
                findings, "MEDIUM", "SQL Injection",
                f"Kemungkinan SQL Injection (boolean-based) pada parameter '{key}'",
                f"Respons TRUE/FALSE berbeda signifikan (true={len(t_body)} byte, false={len(f_body)} byte). Perlu verifikasi manual.",
                "Gunakan prepared statements; verifikasi manual dengan izin tertulis.",
            )
        elif q_code in (403, 406, 429):
            result["note"] = "Beberapa probe diblokir (kemungkinan ada WAF/filter)."

    if not result["findings_detail"] and result["tested"] and not result["note"]:
        result["note"] = "Tidak terdeteksi indikator SQLi pada parameter yang diuji."
    return result


def active_xss_check(url: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    """
    Deteksi XSS berbasis refleksi output tanpa eksekusi JavaScript:
    - <b>...</b> untuk cek apakah HTML di-escape
    - tanda kutip untuk cek escaping konteks atribut
    """
    parsed = parse.urlparse(url)
    qs = parse.parse_qs(parsed.query, keep_blank_values=True)
    result: Dict[str, Any] = {"tested": False, "params_checked": [], "findings_detail": [], "note": ""}
    if not qs:
        result["note"] = "Tidak ada parameter GET untuk diuji XSS."
        return result

    for key in list(qs.keys())[:8]:
        html_params = {k: v[:] for k, v in qs.items()}
        html_params[key] = [XSS_HTML_MARKER]
        resp, _ = make_request(param_url(parsed, html_params), timeout=timeout)
        if resp is None:
            continue
        body = read_body(resp)
        close_resp(resp)
        result["tested"] = True
        result["params_checked"].append(key)

        escaped = "&lt;b&gt;csbg_xss_mark&lt;/b&gt;" in body.lower()
        raw = XSS_HTML_MARKER.lower() in body.lower()
        if raw and not escaped:
            result["findings_detail"].append({"param": key, "type": "unescaped-html-reflection"})
            add_finding(
                findings, "HIGH", "XSS",
                f"Kemungkinan XSS (HTML tidak di-escape) pada parameter '{key}'",
                f"Marker HTML <b>... </b> muncul apa adanya di response tanpa HTML-encoding.",
                "Lakukan output encoding sesuai konteks (HTML/attribute/JS/URL) dan aktifkan CSP ketat.",
            )
            continue

        attr_params = {k: v[:] for k, v in qs.items()}
        attr_params[key] = [XSS_ATTR_MARKER]
        resp2, _ = make_request(param_url(parsed, attr_params), timeout=timeout)
        if resp2 is None:
            continue
        body2 = read_body(resp2)
        close_resp(resp2)
        if XSS_ATTR_MARKER in body2:
            result["findings_detail"].append({"param": key, "type": "unescaped-quote-reflection"})
            add_finding(
                findings, "MEDIUM", "XSS",
                f"Kemungkinan XSS (kutip tidak di-escape) pada parameter '{key}'",
                f"Marker dengan tanda kutip muncul apa adanya di response HTML.",
                "Escape karakter khusus seperti \" ' < > & pada output/atribut HTML.",
            )

    if not result["findings_detail"] and result["tested"] and not result["note"]:
        result["note"] = "Tidak ada refleksi HTML/kutip tak-ter-escape yang terdeteksi."
    return result


def check_reflection(url: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    """Refleksi token polos (informasi tambahan; temuan XSS ditangani oleh active_xss_check)."""
    parsed = parse.urlparse(url)
    qs = parse.parse_qs(parsed.query, keep_blank_values=True)
    result: Dict[str, Any] = {"tested": False, "reflected_params": [], "note": ""}
    test_params = {k: v[:] for k, v in qs.items()}
    if not test_params:
        test_params["csbg_test"] = [REFLECTION_TOKEN]
    else:
        for k in list(test_params.keys())[:8]:
            test_params[k] = [REFLECTION_TOKEN]

    resp, err = make_request(param_url(parsed, test_params), timeout=timeout)
    if resp is None:
        result["note"] = f"Tidak bisa menguji refleksi: {err}"
        return result
    body = read_body(resp)
    close_resp(resp)
    result["tested"] = True
    if REFLECTION_TOKEN in body:
        result["reflected_params"] = list(test_params.keys())
    else:
        result["note"] = "Token uji tidak tercermin."
    return result


def check_open_redirect(url: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    parsed = parse.urlparse(url)
    qs = parse.parse_qs(parsed.query, keep_blank_values=True)
    result: Dict[str, Any] = {"tested": False, "note": ""}
    candidates = [k for k in qs if k.lower() in REDIRECT_PARAMS]
    if not candidates:
        result["note"] = "Tidak ada parameter redirect yang jelas."
        return result
    benign_external = "https://example.com/csbg-redirect-check"
    for key in candidates[:5]:
        p = {k: v[:] for k, v in qs.items()}
        p[key] = [benign_external]
        resp, _ = make_request(param_url(parsed, p), timeout=timeout, allow_redirects=False)
        if resp is None:
            continue
        result["tested"] = True
        code = get_status(resp)
        loc = ""
        try:
            loc = resp.headers.get("Location", "")
        except Exception:
            pass
        close_resp(resp)
        if code in (301, 302, 303, 307, 308) and loc:
            loc_host = parse.urlparse(loc).netloc.lower()
            if loc_host and loc_host != parsed.netloc.lower() and "example.com" in loc_host:
                add_finding(
                    findings, "MEDIUM", "Open Redirect",
                    f"Kemungkinan Open Redirect pada parameter '{key}'",
                    f"Redirect ke domain eksternal: {loc}",
                    "Validasi nilai redirect terhadap daftar origin/internal path yang diizinkan.",
                )
                result["note"] = f"Indikasi open redirect pada '{key}'."
                return result
    if result["tested"] and not result["note"]:
        result["note"] = "Tidak terdeteksi redirect eksternal."
    return result


# ---------------------------------------------------------------------------
# REPORT
# ---------------------------------------------------------------------------

def fetch_main(url: str, timeout: int) -> Dict[str, Any]:
    resp, err = make_request(url, method="GET", timeout=timeout)
    out: Dict[str, Any] = {"ok": False, "error": err, "final_url": url, "status": None, "headers": {}, "body": ""}
    if resp is None:
        return out
    try:
        out["ok"] = True
        out["status"] = get_status(resp)
        out["final_url"] = getattr(resp, "url", url) or url
        try:
            out["headers"] = {k: v for k, v in resp.headers.items()}
        except Exception:
            pass
        out["body"] = read_body(resp)
    finally:
        close_resp(resp)
    return out


def print_report(report: Dict[str, Any]) -> None:
    checks = report.get("checks", {})
    print()
    print(bold("TARGET REPORT"))
    print("-" * 72)
    print(f"Target       : {report['target']}")
    print(f"Final URL    : {report.get('final_url', '-')}")
    print(f"Status       : {report.get('status', '-')}")
    print(f"Mode         : {'Passive + Active (berizin)' if report.get('active_enabled') else 'Passive only'}")
    print(f"Scanned at   : {report['scanned_at']}")
    print()

    print(bold("[1] Transport / HTTPS / TLS"))
    https = checks.get("https", {})
    tls = checks.get("tls", {})
    print(f"  HTTPS reachable     : {https.get('https_reachable')}")
    print(f"  HTTP -> HTTPS redir : {https.get('http_redirects_to_https')}")
    print(f"  TLS version         : {tls.get('tls_version') or '-'}")
    print(f"  Cert expired        : {tls.get('not_after') or '-'} (sisa {tls.get('days_left')} hari)")
    if https.get("note"):
        print(f"  Note                : {https['note']}")
    if tls.get("note") and tls.get("tls_version") is None:
        print(f"  TLS note            : {tls['note']}")
    print()

    print(bold("[2] Security Headers"))
    for item in checks.get("security_headers", []):
        st = item["status"]
        mark = green("[PRESENT]") if st == "PRESENT" else (red("[MISSING]") if st == "MISSING" else yellow("[SKIP]   "))
        print(f"  {mark} {item['header']}")
        if item.get("value"):
            print(f"           value: {item['value']}")
        if item.get("note") and st != "PRESENT":
            print(f"           note : {item['note']}")
    print()

    print(bold("[3] CORS"))
    cors = checks.get("cors", {})
    print(f"  ACAO: {cors.get('acao') or '-'} | ACAC: {cors.get('acac') or '-'} | Origin echo: {cors.get('origin_echo') or '-'}")
    print()

    print(bold("[4] Info Disclosure / Cookies"))
    leaks = checks.get("info_disclosure", [])
    if leaks:
        for l in leaks:
            print(f"  {yellow('[LEAK]')} {l['header']}: {l['value']}")
    else:
        print(f"  {green('[OK]')} Tidak ada header versi teknologi.")
    cookies = checks.get("cookies", [])
    if cookies:
        for ck in cookies:
            mark = yellow("[WARN]") if ck["issues"] else green("[OK]  ")
            print(f"  {mark} {ck['cookie']}" + (f" -> {', '.join(ck['issues'])}" if ck["issues"] else ""))
    else:
        print("  Tidak ada Set-Cookie.")
    print()

    print(bold("[5] HTTP Methods"))
    methods = checks.get("http_methods", {})
    print(f"  Allow: {methods.get('allow') or methods.get('note') or '-'}")
    print()

    print(bold("[6] SQL Injection"))
    sqli = checks.get("sqli_active", {})
    passive_sqli = checks.get("passive_sqli_indicator", [])
    if passive_sqli:
        print(f"  {red('[PASSIVE WARN]')} Indikator error DB: {', '.join(passive_sqli)}")
    if not report.get("active_enabled"):
        print("  {0} Mode pasif: jalankan dengan --authorized untuk probe aktif.".format(yellow("[SKIP]")))
    elif sqli.get("findings_detail"):
        for d in sqli["findings_detail"]:
            print(f"  {red('[WARN]')} param '{d['param']}' -> {d['type']}")
    else:
        print(f"  {green('[OK]')} {sqli.get('note') or 'Tidak ada indikator SQLi.'}")
    print()

    print(bold("[7] XSS / Refleksi Output"))
    xss = checks.get("xss_active", {})
    ref = checks.get("reflection", {})
    print(f"  Reflected plain token: {', '.join(ref.get('reflected_params', [])) or '-'}")
    if not report.get("active_enabled"):
        print(f"  {yellow('[SKIP]')} Mode pasif: jalankan dengan --authorized untuk probe aktif.")
    elif xss.get("findings_detail"):
        for d in xss["findings_detail"]:
            print(f"  {red('[WARN]')} param '{d['param']}' -> {d['type']}")
    else:
        print(f"  {green('[OK]')} {xss.get('note') or 'Tidak ada indikator XSS.'}")
    print()

    print(bold("[8] Open Redirect"))
    orr = checks.get("open_redirect", {})
    if not report.get("active_enabled"):
        print(f"  {yellow('[SKIP]')} Butuh mode aktif.")
    else:
        print(f"  {green('[OK]')} {orr.get('note') or 'Tidak terdeteksi.'}" if not any(
            f["category"] == "Open Redirect" for f in report.get("findings", [])
        ) else f"  {red('[WARN]')} {orr.get('note')}")
    print()

    print(bold("[9] File Sensitif / Endpoint Admin"))
    for item in checks.get("sensitive_paths", []):
        mark = red("[FOUND]") if item["status"] == "FOUND" else (yellow("[ERR]  ") if item["status"] == "ERROR" else green("[OK]   "))
        print(f"  {mark} {item['path']:<24} code={item.get('code')!s:<4} {item.get('detail','')}")
    for item in checks.get("admin_endpoints", []):
        mark = red("[FOUND]") if item["status"] == "FOUND" else (yellow("[ERR]  ") if item["status"] == "ERROR" else green("[OK]   "))
        print(f"  {mark} {item['path']:<24} code={item.get('code')!s:<4} {item.get('detail','')}")
    print()

    print(bold("[10] Directory Listing / Verbose Errors"))
    print(f"  Directory listing: {red('YES') if checks.get('directory_listing') else green('NO')}")
    ve = checks.get("verbose_errors", [])
    print(f"  Verbose error    : {red(', '.join(ve)) if ve else green('Tidak terdeteksi')}")
    print()

    print(bold("[11] Lab Mode / Pre-flight & PoC Konten"))
    lab_info = checks.get("lab_preflight")
    if lab_info:
        print(f"  Scope lab OK     : {lab_info.get('scope_ok')}")
        print(f"  Teknologi lab    : {lab_info.get('tech') or '-'}")
        print(f"  robots / sec.txt : {lab_info.get('robots_txt')} / {lab_info.get('security_txt')}")
    poc = checks.get("lab_content_poc")
    if poc and poc.get("tested"):
        print(f"  {red('[POC OK]') if poc.get('success') else green('[POC NO]')} {poc.get('note')} (marker: {poc.get('marker')})")
    else:
        print(f"  {yellow('[SKIP]')} Aktifkan dengan --lab --lab-poc (hanya di lab lokal).")
    print()

    print(bold("[12] Database Enumeration (Lab / sqlmap-style)"))
    dump = checks.get("lab_db_dump", {})
    if dump.get("tested"):
        print(f"  DBMS: {dump.get('dbms')} | Database: {dump.get('database')}")
        for tbl, meta in dump.get("tables", {}).items():
            print(f"  {cyan('Table')}: {tbl} [{len(meta.get('columns', []))} kolom, {len(meta.get('rows', []))} baris]")
    else:
        print(f"  {yellow('[SKIP]')} Aktifkan dengan --lab --lab-dump (hanya di lab lokal).")
    print()

    counts = report.get("summary", {})
    print(bold("SUMMARY"))
    print("-" * 72)
    print(
        f"  HIGH: {red(str(counts.get('HIGH', 0)))}  "
        f"MEDIUM: {yellow(str(counts.get('MEDIUM', 0)))}  "
        f"LOW: {cyan(str(counts.get('LOW', 0)))}  | Total: {sum(counts.values())}"
    )
    print()
    print(yellow("Penjelasan:"))
    print("  - Temuan adalah indikator otomatis, bukan bukti eksploitasi final; verifikasi manual tetap diperlukan.")
    print("  - Probe aktif hanya read-only GET dan tidak mengirim payload destruktif/eksfiltrasi.")
    print("  - Gunakan HANYA pada website milik sendiri / dengan izin tertulis.")


# ---------------------------------------------------------------------------
# LAB MODE (localhost / private network only, reversibel)
# ---------------------------------------------------------------------------

LAB_MARKER_PREFIX = "CSBG_LAB_POC_"

# Database tiruan di memori untuk server lab (tujuan edukasi, bukan data nyata)
LAB_DB = {
    "dbms": "SQLite (lab simulation)",
    "database": "lab_db",
    "tables": {
        "lab_users": {
            "columns": ["id", "username", "email", "role"],
            "rows": [
                ["1", "admin", "admin@lab.local", "administrator"],
                ["2", "bob", "bob@lab.local", "user"],
                ["3", "alice", "alice@lab.local", "user"],
            ],
        },
        "lab_orders": {
            "columns": ["id", "item", "qty"],
            "rows": [
                ["1", "Laptop", "2"],
                ["2", "Mouse", "5"],
            ],
        },
    },
}

LAB_ENUM_TOKENS = {
    "db": "CSBG_ENUM_DB",
    "tables": "CSBG_ENUM_TABLES",
    "cols": "CSBG_ENUM_COLS",
    "rows": "CSBG_ENUM_ROWS",
}


def is_lab_target(url: str) -> bool:
    host = (parse.urlparse(url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
        return True
    if host.startswith(("127.", "10.", "192.168.")):
        return True
    parts = host.split(".")
    if len(parts) == 4 and parts[0] == "172" and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
        return True
    return False


def preflight_lab(target: str, timeout: int) -> Dict[str, Any]:
    """Urutan kerja sebelum/awal scan: validasi scope -> identifikasi target."""
    info: Dict[str, Any] = {
        "host": parse.urlparse(target).hostname or "",
        "scope_ok": is_lab_target(target),
        "tech": "",
        "robots_txt": False,
        "security_txt": False,
    }
    print(bold("\n=== PRE-FLIGHT: URUTAN KERJA LAB ==="))
    print(f"  [1] Validasi scope lab (localhost/private) : {'OK' if info['scope_ok'] else 'GAGAL'}")
    if not info["scope_ok"]:
        print(red("      Target bukan jaringan lokal/private. Mode lab ditolak."))
        return info

    resp, err = make_request(target, timeout=timeout)
    if resp is not None:
        try:
            info["tech"] = resp.headers.get("Server", "") + " | " + resp.headers.get("X-Powered-By", "")
            info["tech"] = info["tech"].strip(" |")
        except Exception:
            pass
        close_resp(resp)
    print(f"  [2] Identifikasi target lab                 : {info['tech'] or (err or 'tidak diketahui')}")

    parsed = parse.urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}"
    for path, key in (("/robots.txt", "robots_txt"), ("/.well-known/security.txt", "security_txt")):
        r, _ = make_request(base + path, timeout=timeout, allow_redirects=False)
        if r is not None:
            code = get_status(r)
            info[key] = code == 200
            close_resp(r)
    print(f"  [3] robots.txt / security.txt               : {info['robots_txt']} / {info['security_txt']}")
    print("  [4] Lanjut: deteksi SQL Injection & XSS -> lalu uji PoC konten lab (opsional)")
    print("=" * 42 + "\n")
    return info


def lab_content_poc(
    target: str,
    findings: List[Dict[str, Any]],
    timeout: int,
    form_path: str = "/guestbook",
    field: str = "content",
) -> Dict[str, Any]:
    """
    Simulasi defacement/perubahan konten HANYA di lab lokal, aman & reversibel:
    mengirim marker teks polos ke form lab lalu mengecek apakah marker tampil.
    Tidak menimpa file, tidak menghapus data, tidak memakai payload JS/HTML.
    """
    result: Dict[str, Any] = {"tested": False, "allowed": is_lab_target(target), "marker": "", "success": False, "note": ""}
    if not result["allowed"]:
        result["note"] = "Ditolak: lab_content_poc hanya untuk host localhost/private."
        return result

    import secrets

    marker = LAB_MARKER_PREFIX + secrets.token_hex(4)
    result["marker"] = marker
    parsed = parse.urlparse(target)
    url = f"{parsed.scheme}://{parsed.netloc}{form_path}"
    data = parse.urlencode({field: marker}).encode("utf-8")
    req = request.Request(
        url,
        data=data,
        headers={
            "User-Agent": f"CyberScurityByGel/{VERSION} (lab-poc)",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=timeout) as r:
            r.read(4096)
    except Exception as e:
        result["note"] = f"POST ke {form_path} gagal: {e}"
        return result

    resp, err = make_request(url, timeout=timeout)
    if resp is None:
        result["note"] = f"GET verifikasi gagal: {err}"
        return result
    body = read_body(resp)
    close_resp(resp)
    result["tested"] = True
    result["success"] = marker in body
    if result["success"]:
        add_finding(
            findings, "HIGH", "Lab PoC",
            "Simulasi perubahan konten lab berhasil (defacement PoC)",
            f"Marker aman '{marker}' terkirim via POST {form_path} ({field}) dan tampil pada halaman.",
            "Di produksi: validasi & sanitasi input, batasi upload, terapkan otorisasi/CSRF, dan aktifkan WAF.",
        )
        result["note"] = "Marker tampil di halaman lab (bukti konsep, reversibel)."
    else:
        result["note"] = "Marker tidak tampil; form lab mungkin membutuhkan path/field lain (--lab-form, --lab-field)."
    return result


def ascii_table(headers: List[str], rows: List[List[str]]) -> str:
    widths = [max(len(str(h)), *(len(str(r[i])) for r in rows)) if rows else len(str(h))
              for i, h in enumerate(headers)]
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    line = "| " + " | ".join(str(h).ljust(widths[i]) for i, h in enumerate(headers)) + " |"
    body = ["| " + " | ".join(str(r[i]).ljust(widths[i]) for i in range(len(headers))) + " |" for r in rows]
    return "\n".join([sep, line, sep] + body + [sep])


def sqlmap_like_lab_dump(target: str, findings: List[Dict[str, Any]], timeout: int) -> Dict[str, Any]:
    """
    Enumasi database bergaya sqlmap HANYA untuk lab lokal bawaan.
    Memakai token tetap yang dikenali server lab; tidak melakukan ekstraksi data
    generik terhadap database sungguhan.
    """
    result: Dict[str, Any] = {
        "allowed": is_lab_target(target),
        "tested": False,
        "dbms": None,
        "database": None,
        "tables": {},
        "error": "",
    }
    if not result["allowed"]:
        result["error"] = "Ditolak: enumerasi database hanya untuk host localhost/private."
        return result

    parsed = parse.urlparse(target)
    qs = parse.parse_qs(parsed.query, keep_blank_values=True)
    param = next(iter(qs.keys()), "q")

    def ask(token: str) -> str:
        p = {k: v[:] for k, v in qs.items()}
        p[param] = [token]
        resp, _ = make_request(param_url(parsed, p), timeout=timeout)
        if resp is None:
            return ""
        body = read_body(resp)
        close_resp(resp)
        m = re.search(r"<pre id=['\"]csbg-enum['\"]>(.*?)</pre>", body, re.S | re.I)
        return html.unescape(m.group(1)).strip() if m else ""

    db_raw = ask(LAB_ENUM_TOKENS["db"])
    if not db_raw:
        result["error"] = "Server lab tidak merespons token enumerasi. Pastikan --start-lab aktif dan target /login."
        return result
    result["tested"] = True
    for line in db_raw.splitlines():
        if line.startswith("DBMS:"):
            result["dbms"] = line.split(":", 1)[1].strip()
        elif line.startswith("DATABASE:"):
            result["database"] = line.split(":", 1)[1].strip()

    tables_raw = ask(LAB_ENUM_TOKENS["tables"])
    table_names = []
    for line in tables_raw.splitlines():
        if line.startswith("TABLES:"):
            table_names = [x.strip() for x in line.split(":", 1)[1].split(",") if x.strip()]

    for tbl in table_names:
        cols_raw = ask(f"{LAB_ENUM_TOKENS['cols']}:{tbl}")
        rows_raw = ask(f"{LAB_ENUM_TOKENS['rows']}:{tbl}")
        cols = []
        rows = []
        for line in cols_raw.splitlines():
            if line.startswith("COLUMNS"):
                cols = [x.strip() for x in line.split(":", 1)[1].split(",") if x.strip()]
        for line in rows_raw.splitlines():
            if line.startswith("ROW:"):
                rows.append([x.strip() for x in line.split(":", 1)[1].split("|")])
        result["tables"][tbl] = {"columns": cols, "rows": rows}

    add_finding(
        findings, "HIGH", "Lab SQLi Dump",
        "Enumerasi database berhasil (simulasi lab)",
        f"Parameter '{param}' rentan; DBMS {result['dbms']}, database {result['database']}, "
        f"{len(result['tables'])} tabel dapat dibaca di lab.",
        "Perbaikan: prepared statements, least-privilege DB user, sembunyikan error, dan WAF.",
    )

    # Tampilan bergaya sqlmap
    print()
    print(cyan("[*] Lab SQL Injection - Database Enumeration (sqlmap-style simulation)"))
    print("---")
    print(f"Parameter: {param} (GET)")
    print(f"    Type    : error-based / lab-enum")
    print(f"    DBMS    : {result['dbms']}")
    print(f"    Database: {result['database']}")
    for tbl, meta in result["tables"].items():
        print(f"\nDatabase: {result['database']}")
        print(f"Table: {tbl} [{len(meta['columns'])} columns]")
        print(ascii_table(meta["columns"], meta["rows"]))
    print("---\n")
    return result


def run_lab_server(port: int = 8080) -> int:
    """
    Server lab lokal sengaja rentan (hanya 127.0.0.1, state di memori):
      /login     -> SQLi (error-based & boolean-based)
      /search    -> XSS reflected (tanpa escape)
      /guestbook -> form POST untuk uji PoC perubahan konten (reversibel)
    """
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    messages: List[str] = ["Selamat datang di lab CYBER SCURITY BY GEL"]

    class LabHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, body: str, code: int = 200, location: str = "") -> None:
            self.send_response(code)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Powered-By", "CSBG-Lab/1.0")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

        def _page(self, content: str) -> str:
            return (
                "<html><head><title>CSBG Local Lab</title></head><body>"
                "<h1>CYBER SCURITY BY GEL - Local Lab</h1>"
                "<p><a href='/login?q=admin'>/login</a> | "
                "<a href='/search?q=hello'>/search</a> | "
                "<a href='/guestbook'>/guestbook</a></p><hr>"
                + content
                + "</body></html>"
            )

        def do_GET(self):
            u = parse.urlparse(self.path)
            q = parse.parse_qs(u.query, keep_blank_values=True)
            v = q.get("q", q.get("user", [""]))[0]
            if u.path in ("/", "/index.html"):
                return self._send(self._page("<p>Lab berjalan di localhost. Pilih modul di atas.</p>"))
            if u.path == "/login":
                # Token enumerasi khusus lab (database tiruan di memori)
                if v == LAB_ENUM_TOKENS["db"]:
                    return self._send(self._page(
                        "<pre id='csbg-enum'>DBMS: " + LAB_DB["dbms"] + "\nDATABASE: " + LAB_DB["database"] + "</pre>"
                    ))
                if v == LAB_ENUM_TOKENS["tables"]:
                    return self._send(self._page("<pre id='csbg-enum'>TABLES: " + ", ".join(LAB_DB["tables"]) + "</pre>"))
                if v.startswith(LAB_ENUM_TOKENS["cols"] + ":"):
                    tbl = v.split(":", 1)[1]
                    meta = LAB_DB["tables"].get(tbl)
                    cols = ", ".join(meta["columns"]) if meta else "(none)"
                    return self._send(self._page("<pre id='csbg-enum'>COLUMNS " + tbl + ": " + cols + "</pre>"))
                if v.startswith(LAB_ENUM_TOKENS["rows"] + ":"):
                    tbl = v.split(":", 1)[1]
                    meta = LAB_DB["tables"].get(tbl)
                    lines = ["ROW: " + " | ".join(r) for r in meta["rows"]] if meta else []
                    return self._send(self._page("<pre id='csbg-enum'>" + "\n".join(lines) + "</pre>"))
                if "'" in v:
                    if "AND '1'='2" in v:
                        return self._send(self._page("<p>Users: </p>"))
                    if "AND '1'='1" in v or "OR '1'='1" in v:
                        return self._send(self._page("<p>LOGIN BERHASIL. Users: admin, bob, alice</p>"))
                    return self._send(self._page("<p>Fatal error: You have an error in your SQL syntax near '" + v + "'</p>"))
                return self._send(self._page("<p>Login user: " + v + "</p><form method='GET'><input name='q'><button>Login</button></form>"))
            if u.path == "/search":
                return self._send(self._page("<p>Hasil pencarian untuk: " + v + "</p><form method='GET'><input name='q'><button>Cari</button></form>"))
            if u.path == "/guestbook":
                items = "".join("<li>" + m + "</li>" for m in messages)
                return self._send(
                    self._page(
                        "<ul>" + items + "</ul>"
                        "<form method='POST'><input name='content'><button>Kirim</button></form>"
                    )
                )
            return self._send(self._page("<p>Not found</p>"), 404)

        def do_POST(self):
            u = parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", "replace")
            if u.path == "/guestbook":
                val = parse.parse_qs(raw).get("content", [""])[0]
                if val:
                    messages.append(val)
                return self._send(self._page("<p>Tersimpan. <a href='/guestbook'>Lihat</a></p>"), 302, "/guestbook")
            return self._send(self._page("<p>Not found</p>"), 404)

    srv = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
    print(banner())
    print(green(f"[+] Local Lab aktif: http://127.0.0.1:{port}/"))
    print("    Modul: /login (SQLi), /search (XSS), /guestbook (PoC konten)")
    print(yellow("    Hanya terikat di 127.0.0.1. Data di memori, hilang saat dihentikan (Ctrl+C)."))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print(red("\n[!] Lab dihentikan."))
    finally:
        srv.server_close()
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cyber-scurity-by-gel",
        description=f"{TOOL_NAME} - web vulnerability checker (authorized use only).",
    )
    p.add_argument("-u", "--url", help="Target URL (contoh: https://target-anda.com)")
    p.add_argument("-t", "--timeout", type=int, default=8, help="Timeout per request detik (default: 8)")
    p.add_argument("-o", "--output", help="Simpan laporan JSON (contoh: report.json)")
    p.add_argument("--no-color", action="store_true", help="Nonaktifkan warna")
    p.add_argument("--skip-paths", action="store_true", help="Lewati cek file sensitif & endpoint admin")
    p.add_argument("--passive-only", action="store_true", help="Hanya cek pasif (tanpa probe SQLi/XSS aktif)")
    p.add_argument("--authorized", action="store_true", help="Konfirmasi memiliki izin untuk probe aktif (non-interaktif)")
    p.add_argument("--lab", action="store_true", help="Mode lab: pre-flight + urutan SQLi/XSS/PoC, hanya host localhost/private")
    p.add_argument("--lab-poc", action="store_true", help="Uji PoC perubahan konten lab (marker aman, reversibel; butuh --lab)")
    p.add_argument("--lab-dump", action="store_true", help="Tampilkan enumerasi database bergaya sqlmap (simulasi lab; butuh --lab)")
    p.add_argument("--lab-form", default="/guestbook", help="Path form lab untuk PoC (default: /guestbook)")
    p.add_argument("--lab-field", default="content", help="Nama field form lab untuk PoC (default: content)")
    p.add_argument("--start-lab", nargs="?", const=8080, type=int, metavar="PORT",
                   help="Jalankan server lab lokal yang sengaja rentan di 127.0.0.1 (default port 8080)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    global COLOR
    if args.no_color:
        COLOR = False

    print(banner())

    if args.start_lab is not None:
        return run_lab_server(args.start_lab)

    target = args.url
    if not target:
        try:
            target = input("Masukkan URL target (contoh: https://target-anda.com): ").strip()
        except EOFError:
            target = ""
    if not target:
        print(red("URL tidak diberikan. Keluar."))
        return 2
    try:
        target = normalize_url(target)
    except ValueError as e:
        print(red(f"URL tidak valid: {e}"))
        return 2

    active_enabled = not args.passive_only
    if active_enabled and not args.authorized:
        if sys.stdin.isatty():
            ans = input(yellow("[?] Probe aktif (SQLi/XSS/Open Redirect read-only) hanya untuk target berizin. Lanjut? [y/N]: ")).strip().lower()
            active_enabled = ans in ("y", "yes")
        else:
            active_enabled = False
            print(yellow("[*] Mode non-interaktif:probe aktif dimatikan. Tambahkan --authorized untuk mengaktifkan."))

    if args.lab and not is_lab_target(target):
        print(red("[!] --lab hanya boleh dipakai pada host localhost/private (127.0.0.1, localhost, 10.x, 192.168.x, 172.16-31.x)."))
        return 2
    if args.lab_poc and not args.lab:
        print(red("[!] --lab-poc wajib dipakai bersamaan dengan --lab."))
        return 2
    if args.lab_dump and not args.lab:
        print(red("[!] --lab-dump wajib dipakai bersamaan dengan --lab."))
        return 2

    parsed = parse.urlparse(target)
    is_https = parsed.scheme == "https"
    print(f"Target : {bold(target)}")
    print(f"Mode   : {'Passive + Active' if active_enabled else 'Passive only'}" + (" | LAB" if args.lab else ""))
    print(yellow("[!] Pastikan Anda punya izin tertulis untuk menguji target ini.\n"))

    findings: List[Dict[str, Any]] = []
    report: Dict[str, Any] = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "active_enabled": active_enabled,
        "checks": {},
        "findings": findings,
    }

    if args.lab:
        report["checks"]["lab_preflight"] = preflight_lab(target, args.timeout)

    print(cyan("[*] Mengambil response utama..."))
    main_res = fetch_main(target, timeout=args.timeout)
    report["status"] = main_res.get("status")
    report["final_url"] = main_res.get("final_url")
    if not main_res.get("ok"):
        print(red(f"[!] Gagal mengambil target: {main_res.get('error')}"))
    headers = main_res.get("headers", {})
    body = main_res.get("body", "")

    print(cyan("[*] HTTPS & TLS..."))
    report["checks"]["https"] = check_https(target, findings, args.timeout)
    report["checks"]["tls"] = check_tls(parsed.netloc, findings, args.timeout)

    print(cyan("[*] Security headers..."))
    report["checks"]["security_headers"] = check_security_headers(headers, findings, is_https)

    print(cyan("[*] CORS..."))
    report["checks"]["cors"] = check_cors(headers, target, findings, args.timeout)

    print(cyan("[*] Info disclosure & cookies..."))
    report["checks"]["info_disclosure"] = check_info_disclosure(headers, findings)
    report["checks"]["cookies"] = check_cookies(headers, findings, is_https)

    print(cyan("[*] HTTP methods..."))
    report["checks"]["http_methods"] = check_http_methods(target, findings, args.timeout)

    print(cyan("[*] Deteksi SQL Injection..."))
    low = body.lower()
    passive_inds = [ind for ind in DB_ERROR_INDICATORS if ind in low]
    if passive_inds:
        add_finding(findings, "HIGH", "SQL Injection", "Indikator error database pada response utama",
                    f"Ditemukan: {', '.join(passive_inds[:4])}",
                    "Sembunyikan error DB; gunakan prepared statements.")
    report["checks"]["passive_sqli_indicator"] = passive_inds
    report["checks"]["sqli_active"] = active_sqli_check(target, findings, args.timeout) if active_enabled else {"tested": False, "findings_detail": [], "note": "Passive only"}

    print(cyan("[*] Deteksi XSS / refleksi..."))
    report["checks"]["reflection"] = check_reflection(target, findings, args.timeout)
    report["checks"]["xss_active"] = active_xss_check(target, findings, args.timeout) if active_enabled else {"tested": False, "findings_detail": [], "note": "Passive only"}

    print(cyan("[*] Deteksi Open Redirect..."))
    report["checks"]["open_redirect"] = check_open_redirect(target, findings, args.timeout) if active_enabled else {"tested": False, "note": "Passive only"}

    if args.skip_paths:
        report["checks"]["sensitive_paths"] = []
        report["checks"]["admin_endpoints"] = []
        print(yellow("[*] Skip cek path & admin endpoint."))
    else:
        print(cyan("[*] Cek file sensitif & endpoint admin..."))
        report["checks"]["sensitive_paths"] = check_paths(
            target, SENSITIVE_PATHS, findings, args.timeout, "Exposed File",
            ("/.env", "/.env.production", "/.git/config", "/db.sql", "/database.sql",
             "/dump.sql", "/backup.zip", "/backup.tar.gz", "/config.php.bak", "/index.php.bak"),
        )
        report["checks"]["admin_endpoints"] = check_paths(
            target, ADMIN_ENDPOINTS, findings, args.timeout, "Admin Endpoint",
            ("/phpmyadmin", "/manager/html", "/actuator/env", "/debug/pprof/", "/.env"),
        )

    print(cyan("[*] Directory listing & verbose errors..."))
    report["checks"]["directory_listing"] = check_directory_listing(body, findings)
    report["checks"]["verbose_errors"] = check_verbose_errors(body, findings)

    report["checks"]["lab_content_poc"] = (
        lab_content_poc(target, findings, args.timeout, args.lab_form, args.lab_field)
        if (args.lab and args.lab_poc)
        else {"tested": False, "note": "Nonaktif (butuh --lab --lab-poc)"}
    )
    report["checks"]["lab_db_dump"] = (
        sqlmap_like_lab_dump(target, findings, args.timeout)
        if (args.lab and args.lab_dump)
        else {"allowed": is_lab_target(target), "tested": False}
    )

    report["summary"] = summarize(findings)
    print_report(report)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
            print(green(f"\n[+] Laporan JSON disimpan: {args.output}"))
        except Exception as e:
            print(red(f"\n[!] Gagal simpan laporan: {e}"))

    return 1 if (report["summary"].get("HIGH", 0) > 0 or report["summary"].get("MEDIUM", 0) > 0) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(red("\n[!] Dibatalkan."))
        sys.exit(130)
