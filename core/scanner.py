import ipaddress, platform, subprocess, socket, concurrent.futures, re
from typing import List, Dict, Any, Tuple
import requests

COMMON_HTTP_PORTS = {80,8080,8000,8443,8888}
TELNET_PORT = 23
SSH_PORT = 22
RTSP_PORT = 554

def ping(host: str, timeout_ms: int = 600) -> bool:
    system = platform.system().lower()
    if system == 'windows':
        cmd = ['ping','-n','1','-w',str(timeout_ms), host]
    else:
        cmd = ['ping','-c','1','-W',str(int(timeout_ms/1000) or 1), host]
    try:
        out = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=(timeout_ms/1000)+1)
        return out.returncode == 0
    except Exception:
        return False

def scan_port(host: str, port: int, timeout: float = 0.8) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False

def grab_http_title(host: str, port: int, timeout: float = 1.5) -> str:
    scheme = 'https' if port in {443,8443} else 'http'
    url = f"{scheme}://{host}:{port}/"
    try:
        r = requests.get(url, timeout=timeout, verify=False, allow_redirects=True)
        m = re.search(r'<title>(.*?)</title>', r.text, flags=re.I|re.S)
        return (m.group(1).strip() if m else '')[:120]
    except Exception:
        return ''

def fingerprint(host: str, open_ports: List[int]):
    fps, warns = [], []
    if TELNET_PORT in open_ports: fps.append('Telnet'); warns.append('Telnet open (disable)')
    if SSH_PORT in open_ports: fps.append('SSH')
    if RTSP_PORT in open_ports: fps.append('RTSP (camera?)')
    if any(p in COMMON_HTTP_PORTS or p==443 for p in open_ports): fps.append('Web UI')
    return fps, warns

def scan_host(host: str, ports: List[int]) -> Dict[str, Any]:
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(64, len(ports)+1)) as ex:
        futs = {ex.submit(scan_port, host, p): p for p in ports}
        for fut in concurrent.futures.as_completed(futs):
            if fut.result(): open_ports.append(futs[fut])
    open_ports.sort()
    http_title = ''
    for p in open_ports:
        if p in COMMON_HTTP_PORTS or p in (80,443):
            http_title = grab_http_title(host, p)
            if http_title: break
    fps, warns = fingerprint(host, open_ports)
    if 80 in open_ports or 8080 in open_ports or 23 in open_ports: warns.append('Check default creds (e.g., admin/admin)')
    return {'ip': host, 'open_ports': open_ports, 'http_title': http_title, 'fingerprints': fps, 'warnings': warns}

def iter_hosts(subnet_cidr: str):
    net = ipaddress.ip_network(subnet_cidr, strict=False)
    for ip in net.hosts(): yield str(ip)

def scan_subnet(subnet_cidr: str, ports: List[int]) -> Dict[str, Any]:
    hosts = list(iter_hosts(subnet_cidr))
    live = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as ex:
        futs = {ex.submit(ping, h): h for h in hosts}
        for fut in concurrent.futures.as_completed(futs):
            if fut.result(): live.append(futs[fut])
    live.sort(key=lambda x: tuple(int(o) for o in x.split('.')))
    results = [scan_host(h, ports) for h in live]
    return {'summary': {'subnet': subnet_cidr, 'hosts_total': len(hosts), 'hosts_up': len(live), 'scanned_ports': sorted(list(set(ports)))}, 'hosts': results}
