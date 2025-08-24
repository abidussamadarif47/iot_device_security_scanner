from flask import Flask, render_template, request, jsonify
from core.scanner import scan_subnet

app = Flask(__name__)

@app.route('/', methods=['GET','POST'])
def index():
    results = None
    subnet = ''
    ports = '22,23,80,443,554,8000,8080,8443'
    if request.method == 'POST':
        subnet = request.form.get('subnet','').strip()
        ports = request.form.get('ports', ports).strip()
        if subnet:
            port_list = [int(p) for p in ports.split(',') if p.strip().isdigit()]
            results = scan_subnet(subnet, port_list)
    return render_template('index.html', results=results, subnet=subnet, ports=ports)

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.get_json() or {}
    subnet = data.get('subnet','').strip()
    ports = data.get('ports', [])
    if isinstance(ports, str):
        ports = [int(p) for p in ports.split(',') if p.strip().isdigit()]
    return jsonify(scan_subnet(subnet, ports))

if __name__ == '__main__':
    app.run(debug=True)
