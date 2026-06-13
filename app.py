from flask import Flask, render_template, request, jsonify
import requests
import socket
import ssl
import datetime
import re
import urllib.parse
import concurrent.futures

app = Flask(__name__)

# ─────────────────────────────────────────
# HELPER: Get base URL
# ─────────────────────────────────────────
def normalize_url(url):
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    return url.rstrip('/')

# ─────────────────────────────────────────
# SCAN 1: Security Headers Check
# ─────────────────────────────────────────
def check_headers(url):
    results = []
    try:
        r = requests.get(url, timeout=8, verify=False, allow_redirects=True)
        headers = r.headers

        security_headers = {
            'Strict-Transport-Security': ('HSTS missing — forces HTTPS', 'high'),
            'X-Frame-Options': ('Clickjacking protection missing', 'medium'),
            'X-Content-Type-Options': ('MIME sniffing protection missing', 'low'),
            'Content-Security-Policy': ('CSP missing — XSS risk increased', 'high'),
            'X-XSS-Protection': ('XSS filter header missing', 'medium'),
            'Referrer-Policy': ('Referrer policy not set', 'low'),
            'Permissions-Policy': ('Permissions policy not defined', 'low'),
        }

        for header, (desc, severity) in security_headers.items():
            if header not in headers:
                results.append({
                    'type': 'Missing Header',
                    'name': header,
                    'description': desc,
                    'severity': severity,
                    'status': 'vulnerable'
                })
            else:
                results.append({
                    'type': 'Header Present',
                    'name': header,
                    'description': f'✓ {header} is properly set',
                    'severity': 'none',
                    'status': 'safe'
                })

        # Check server info leakage
        if 'Server' in headers:
            results.append({
                'type': 'Info Leakage',
                'name': 'Server Header Exposed',
                'description': f'Server reveals: {headers["Server"]}',
                'severity': 'medium',
                'status': 'vulnerable'
            })

        return results, r.status_code

    except requests.exceptions.SSLError:
        return [{'type': 'SSL Error', 'name': 'SSL Certificate Issue',
                 'description': 'SSL verification failed', 'severity': 'high', 'status': 'vulnerable'}], 0
    except Exception as e:
        return [{'type': 'Error', 'name': 'Connection Failed',
                 'description': str(e), 'severity': 'high', 'status': 'error'}], 0


# ─────────────────────────────────────────
# SCAN 2: SSL Certificate Check
# ─────────────────────────────────────────
def check_ssl(hostname):
    results = []
    try:
        ctx = ssl.create_default_context()
        conn = ctx.wrap_socket(socket.socket(), server_hostname=hostname)
        conn.settimeout(6)
        conn.connect((hostname, 443))
        cert = conn.getpeercert()
        conn.close()

        # Expiry check
        expire_str = cert['notAfter']
        expire_date = datetime.datetime.strptime(expire_str, '%b %d %H:%M:%S %Y %Z')
        days_left = (expire_date - datetime.datetime.utcnow()).days

        if days_left < 0:
            results.append({'type': 'SSL', 'name': 'Certificate Expired',
                            'description': f'Certificate expired {abs(days_left)} days ago!',
                            'severity': 'critical', 'status': 'vulnerable'})
        elif days_left < 30:
            results.append({'type': 'SSL', 'name': 'Certificate Expiring Soon',
                            'description': f'Only {days_left} days until expiry',
                            'severity': 'high', 'status': 'vulnerable'})
        else:
            results.append({'type': 'SSL', 'name': 'SSL Certificate Valid',
                            'description': f'Certificate valid for {days_left} more days',
                            'severity': 'none', 'status': 'safe'})

        # Check issuer
        issuer = dict(x[0] for x in cert['issuer'])
        results.append({'type': 'SSL', 'name': 'Certificate Issuer',
                        'description': f'Issued by: {issuer.get("organizationName", "Unknown")}',
                        'severity': 'none', 'status': 'info'})

    except ssl.SSLCertVerificationError:
        results.append({'type': 'SSL', 'name': 'Invalid SSL Certificate',
                        'description': 'Certificate could not be verified',
                        'severity': 'critical', 'status': 'vulnerable'})
    except Exception as e:
        results.append({'type': 'SSL', 'name': 'SSL Check Failed',
                        'description': f'Could not connect on port 443: {str(e)}',
                        'severity': 'medium', 'status': 'error'})

    return results


# ─────────────────────────────────────────
# SCAN 3: Sensitive Files Check
# ─────────────────────────────────────────
def check_sensitive_files(url):
    results = []
    sensitive_paths = [
        ('/.env', 'Environment file exposed — may contain passwords/keys', 'critical'),
        ('/admin', 'Admin panel accessible', 'high'),
        ('/wp-admin', 'WordPress admin panel found', 'high'),
        ('/phpmyadmin', 'phpMyAdmin exposed', 'critical'),
        ('/.git/config', 'Git config exposed — source code leak risk', 'critical'),
        ('/backup.zip', 'Backup file exposed', 'high'),
        ('/robots.txt', 'Robots.txt found — may reveal hidden paths', 'low'),
        ('/sitemap.xml', 'Sitemap found', 'low'),
        ('/config.php', 'Config file exposed', 'critical'),
        ('/README.md', 'README exposed — reveals tech stack', 'low'),
    ]

    def check_path(path_info):
        path, desc, severity = path_info
        try:
            r = requests.get(url + path, timeout=5, verify=False, allow_redirects=False)
            if r.status_code in [200, 301, 302]:
                return {'type': 'Sensitive File', 'name': path,
                        'description': desc, 'severity': severity, 'status': 'vulnerable'}
            else:
                return {'type': 'Sensitive File', 'name': path,
                        'description': f'{path} not accessible (good)',
                        'severity': 'none', 'status': 'safe'}
        except:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = executor.map(check_path, sensitive_paths)
        for r in futures:
            if r:
                results.append(r)

    return results


# ─────────────────────────────────────────
# SCAN 4: Open Ports Check
# ─────────────────────────────────────────
def check_ports(hostname):
    results = []
    common_ports = {
        21: ('FTP', 'File transfer — often unencrypted', 'high'),
        22: ('SSH', 'Secure shell — check if brute-force protected', 'medium'),
        23: ('Telnet', 'Unencrypted remote access — very dangerous', 'critical'),
        25: ('SMTP', 'Mail server', 'medium'),
        80: ('HTTP', 'Unencrypted web traffic', 'low'),
        443: ('HTTPS', 'Encrypted web traffic — good', 'none'),
        3306: ('MySQL', 'Database port exposed publicly — dangerous!', 'critical'),
        3389: ('RDP', 'Remote Desktop exposed — high risk', 'critical'),
        5432: ('PostgreSQL', 'Database port exposed publicly', 'critical'),
        8080: ('HTTP Alt', 'Alternative HTTP port open', 'medium'),
        8443: ('HTTPS Alt', 'Alternative HTTPS port', 'low'),
        27017: ('MongoDB', 'MongoDB exposed — often unauthenticated!', 'critical'),
    }

    def scan_port(port_info):
        port, (service, desc, severity) = port_info
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.5)
            result = sock.connect_ex((hostname, port))
            sock.close()
            if result == 0:
                status = 'safe' if severity == 'none' else 'vulnerable'
                return {'type': 'Open Port', 'name': f'Port {port} ({service})',
                        'description': desc, 'severity': severity, 'status': status}
            else:
                return {'type': 'Port', 'name': f'Port {port} ({service})',
                        'description': f'Port {port} is closed (good)',
                        'severity': 'none', 'status': 'safe'}
        except:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = executor.map(scan_port, common_ports.items())
        for r in futures:
            if r:
                results.append(r)

    return results


# ─────────────────────────────────────────
# SCAN 5: DNS & WHOIS Info
# ─────────────────────────────────────────
def check_dns(hostname):
    results = []
    try:
        ip = socket.gethostbyname(hostname)
        results.append({'type': 'DNS', 'name': 'IP Address Resolved',
                        'description': f'Resolved to: {ip}',
                        'severity': 'none', 'status': 'info'})
    except Exception as e:
        results.append({'type': 'DNS', 'name': 'DNS Resolution Failed',
                        'description': str(e), 'severity': 'high', 'status': 'error'})
    return results


# ─────────────────────────────────────────
# MAIN SCAN ROUTE
# ─────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')


@app.route('/scan', methods=['POST'])
def scan():
    data = request.get_json()
    target = data.get('target', '').strip()

    if not target:
        return jsonify({'error': 'No target provided'}), 400

    url = normalize_url(target)
    parsed = urllib.parse.urlparse(url)
    hostname = parsed.hostname

    all_results = []
    summary = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'safe': 0, 'info': 0}

    # Run all scans
    header_results, status_code = check_headers(url)
    ssl_results = check_ssl(hostname)
    file_results = check_sensitive_files(url)
    port_results = check_ports(hostname)
    dns_results = check_dns(hostname)

    all_results = header_results + ssl_results + file_results + port_results + dns_results

    # Build summary
    for r in all_results:
        sev = r.get('severity', 'none')
        if sev == 'critical':   summary['critical'] += 1
        elif sev == 'high':     summary['high'] += 1
        elif sev == 'medium':   summary['medium'] += 1
        elif sev == 'low':      summary['low'] += 1
        elif r['status'] == 'safe': summary['safe'] += 1
        else:                   summary['info'] += 1

    # Risk score
    risk_score = (summary['critical'] * 10 + summary['high'] * 5 +
                  summary['medium'] * 3 + summary['low'] * 1)

    if risk_score == 0:
        risk_label = 'Secure'
        risk_color = '#22c55e'
    elif risk_score <= 10:
        risk_label = 'Low Risk'
        risk_color = '#84cc16'
    elif risk_score <= 25:
        risk_label = 'Moderate Risk'
        risk_color = '#f97316'
    elif risk_score <= 50:
        risk_label = 'High Risk'
        risk_color = '#ef4444'
    else:
        risk_label = 'Critical Risk'
        risk_color = '#dc2626'

    return jsonify({
        'target': url,
        'hostname': hostname,
        'status_code': status_code,
        'results': all_results,
        'summary': summary,
        'risk_score': risk_score,
        'risk_label': risk_label,
        'risk_color': risk_color,
        'scan_time': datetime.datetime.now().strftime("%d %b %Y, %I:%M %p")
    })


if __name__ == '__main__':
    app.run(debug=True)