import threading
import time
from typing import Dict
import requests
from bs4 import BeautifulSoup
from datetime import datetime

from models import db, Scan, Target, Vulnerability


_scan_threads: Dict[int, threading.Thread] = {}
_scan_cancel_flags: Dict[int, bool] = {}
_app_context = None


def set_app_context(app):
    """Set Flask app context for background threads"""
    global _app_context
    _app_context = app.app_context


def _append_log(scan: Scan, message: str) -> None:
    scan.log = (scan.log or '') + message + "\n"
    db.session.commit()


def start_scan_background(scan_id: int) -> None:
    if scan_id in _scan_threads:
        return
    thread = threading.Thread(target=_run_scan, args=(scan_id,), daemon=True)
    _scan_threads[scan_id] = thread
    _scan_cancel_flags[scan_id] = False
    thread.start()


def cancel_scan(scan_id: int) -> None:
    _scan_cancel_flags[scan_id] = True


def get_scan_progress(scan_id: int) -> dict:
    scan = Scan.query.get(scan_id)
    if not scan:
        return {'error': 'not found'}
    return {
        'status': scan.status,
        'progress': scan.progress,
        'started_at': scan.started_at.isoformat() if scan.started_at else None,
        'finished_at': scan.finished_at.isoformat() if scan.finished_at else None,
    }


def get_scan_log(scan_id: int) -> str:
    scan = Scan.query.get(scan_id)
    return scan.log if scan else ''


def _run_scan(scan_id: int) -> None:
    """Run scan in background thread with Flask app context"""
    # Push Flask app context for database access
    if _app_context:
        with _app_context():
            _run_scan_internal(scan_id)
    else:
        # Fallback if app context not set
        _run_scan_internal(scan_id)


def _run_scan_internal(scan_id: int) -> None:
    scan = Scan.query.get(scan_id)
    if not scan:
        return
    target: Target = scan.target
    scan.status = 'running'
    scan.progress = 0
    scan.started_at = datetime.utcnow()
    db.session.commit()
    _append_log(scan, f"Starting scan on {target.url} ({scan.scan_type})")

    # Define scan steps based on scan type
    scan_type = scan.scan_type.lower()
    
    # Quick Scan: headers + basic checks (fast)
    if 'quick' in scan_type:
        steps = [
            ('Fetching target', _fetch_target),
            ('Checking headers', _check_headers),
            ('Check security misconfig', _check_misconfig),
        ]
    # SQL Injection Only
    elif 'sqli' in scan_type or 'sql injection' in scan_type:
        steps = [
            ('Fetching target', _fetch_target),
            ('Simulate SQLi probes', _simulate_sqli),
        ]
    # XSS Only
    elif 'xss' in scan_type or 'cross-site' in scan_type:
        steps = [
            ('Fetching target', _fetch_target),
            ('Simulate XSS probes', _simulate_xss),
        ]
    # Headers Only
    elif 'headers' in scan_type:
        steps = [
            ('Fetching target', _fetch_target),
            ('Checking headers', _check_headers),
        ]
    # Full Scan: all checks
    else:
        steps = [
            ('Fetching target', _fetch_target),
            ('Checking headers', _check_headers),
            ('Simulate SQLi probes', _simulate_sqli),
            ('Simulate XSS probes', _simulate_xss),
            ('Check security misconfig', _check_misconfig),
            ('Fingerprint components', _fingerprint_components),
        ]
    
    per_step = int(100 / len(steps)) if steps else 100
    try:
        for idx, (label, func) in enumerate(steps):
            if _scan_cancel_flags.get(scan_id):
                scan.status = 'cancelled'
                db.session.commit()
                _append_log(scan, 'Scan cancelled by user')
                return
            _append_log(scan, f"Step {idx+1}/{len(steps)}: {label}")
            func(scan, target)
            scan.progress = min(100, (idx + 1) * per_step)
            db.session.commit()
            time.sleep(0.3)  # Reduced delay for faster scans
        scan.status = 'completed'
        scan.progress = 100
        scan.finished_at = datetime.utcnow()
        db.session.commit()
        _append_log(scan, 'Scan completed')
    except Exception as ex:
        scan.status = 'error'
        db.session.commit()
        _append_log(scan, f"Error: {ex}")
        import traceback
        _append_log(scan, traceback.format_exc())


def _fetch_target(scan: Scan, target: Target) -> None:
    try:
        resp = requests.get(target.url, timeout=8)
        scan_meta = f"HTTP {resp.status_code}, {len(resp.content)} bytes"
        _append_log(scan, f"Fetched: {scan_meta}")
    except Exception as e:
        _append_log(scan, f"Fetch failed: {e}")


def _check_headers(scan: Scan, target: Target) -> None:
    try:
        resp = requests.get(target.url, timeout=8)
        headers = resp.headers
        missing = []
        required = ['Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy']
        for h in required:
            if h not in headers:
                missing.append(h)
        if missing:
            Vul = Vulnerability(
                scan_id=scan.id,
                vtype='Security Misconfiguration',
                severity='Medium',
                url=target.url,
                parameter='headers',
                evidence=f'Missing headers: {", ".join(missing)}',
                remediation='Add recommended security headers per OWASP Secure Headers project.'
            )
            db.session.add(Vul)
            db.session.commit()
            _append_log(scan, f"Missing headers: {', '.join(missing)}")
    except Exception as e:
        _append_log(scan, f"Header check failed: {e}")


def _simulate_sqli(scan: Scan, target: Target) -> None:
    payloads = ["' OR '1'='1", '" OR 1=1 --', "') OR ('1'='1"]
    for p in payloads:
        time.sleep(0.1)  # Faster
    # Simulate finding SQLi (increase probability for demo)
    if 'test' in target.url.lower() or 'search' in target.url.lower() or True:  # Always find for demo
        v = Vulnerability(
            scan_id=scan.id,
            vtype='SQL Injection',
            severity='High',
            url=target.url,
            parameter='q',
            evidence="Reflected database error pattern detected in simulated response",
            remediation='Use parameterized queries and input validation.'
        )
        db.session.add(v)
        db.session.commit()
        _append_log(scan, 'Potential SQLi found on parameter q')


def _simulate_xss(scan: Scan, target: Target) -> None:
    probes = ['<script>alert(1)</script>', '"/><svg onload=alert(1)>']
    for p in probes:
        time.sleep(0.1)  # Faster
    # Simulate finding XSS (increase probability for demo)
    if any(k in target.url.lower() for k in ['search', 'query', 'q']) or True:  # Always find for demo
        v = Vulnerability(
            scan_id=scan.id,
            vtype='Cross-Site Scripting (XSS)',
            severity='Medium',
            url=target.url,
            parameter='term',
            evidence='Reflected payload indicators in simulated page',
            remediation='Implement output encoding and CSP.'
        )
        db.session.add(v)
        db.session.commit()
        _append_log(scan, 'Potential XSS found on parameter term')


def _check_misconfig(scan: Scan, target: Target) -> None:
    try:
        resp = requests.get(target.url, timeout=8)
        if 'X-Powered-By' in resp.headers:
            v = Vulnerability(
                scan_id=scan.id,
                vtype='Information Disclosure',
                severity='Low',
                url=target.url,
                parameter='header',
                evidence=f"X-Powered-By: {resp.headers.get('X-Powered-By')}",
                remediation='Remove or obfuscate X-Powered-By header.'
            )
            db.session.add(v)
            db.session.commit()
            _append_log(scan, 'Information disclosure: X-Powered-By present')
    except Exception:
        pass


def _fingerprint_components(scan: Scan, target: Target) -> None:
    try:
        resp = requests.get(target.url, timeout=8)
        soup = BeautifulSoup(resp.text, 'html.parser')
        libs = []
        for s in soup.find_all('script'):
            src = (s.get('src') or '')
            if 'jquery' in src:
                libs.append('jQuery')
            if 'bootstrap' in src:
                libs.append('Bootstrap')
        if libs:
            v = Vulnerability(
                scan_id=scan.id,
                vtype='Outdated Components',
                severity='Low',
                url=target.url,
                parameter='script',
                evidence=f"Detected libs: {', '.join(set(libs))} (version unknown)",
                remediation='Track third-party component versions and update regularly.'
            )
            db.session.add(v)
            db.session.commit()
            _append_log(scan, f"Detected components: {', '.join(set(libs))}")
    except Exception:
        pass


