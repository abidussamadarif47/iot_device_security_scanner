import argparse, json
from core.scanner import scan_subnet
ap = argparse.ArgumentParser()
ap.add_argument('--subnet', required=True)
ap.add_argument('--ports', default='22,23,80,443,554,8000,8080,8443')
ap.add_argument('--outfile', default='scan_results.json')
args = ap.parse_args()
ports = [int(p) for p in args.ports.split(',') if p.strip().isdigit()]
res = scan_subnet(args.subnet, ports)
print(json.dumps(res, indent=2))
with open(args.outfile,'w',encoding='utf-8') as f: json.dump(res, f, indent=2)
print('Saved ->', args.outfile)
