import os
import json
import time
import socket
from datetime import datetime
from flask import Flask, request, jsonify, render_template_string
from user_agents import parse

app = Flask(__name__)

# Ensure logs directory exists
os.makedirs('logs', exist_ok=True)

LOG_FILE = 'logs/access.log'
HONEYPOT_PORTS = [22, 80, 8080, 3306, 5432]  # Common ports to monitor

def log_connection(ip, port, user_agent, path, method, headers, data=None):
    """Log connection details to a file."""
    timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    ua = parse(user_agent)
    
    log_entry = {
        'timestamp': timestamp,
        'ip': ip,
        'port': port,
        'method': method,
        'path': path,
        'user_agent': user_agent,
        'browser': f"{ua.browser.family} {ua.browser.version_string}",
        'os': f"{ua.os.family} {ua.os.version_string}",
        'device': f"{ua.device.family}",
        'headers': dict(headers),
        'data': data if data else {}
    }
    
    with open(LOG_FILE, 'a') as f:
        f.write(json.dumps(log_entry) + '\n')
    
    print(f"[!] Connection logged: {ip} - {timestamp} - {method} {path}")

def _read_logs(limit=200):
    """Read the last N log entries from the JSONL log file, newest first."""
    entries = []
    if not os.path.exists(LOG_FILE):
        return entries
    try:
        with open(LOG_FILE, 'r') as f:
            lines = f.readlines()
        for line in lines[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                entries.append(obj)
            except json.JSONDecodeError:
                continue
        # newest first
        entries.reverse()
    except Exception as e:
        print(f"[!] Failed to read logs: {e}")
    return entries

# Human-friendly landing page
@app.route('/')
def index():
    return render_template_string(
        """
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Honeypot</title>
            <style>
                :root { --bg:#0f172a; --card:#111827; --muted:#94a3b8; --text:#e5e7eb; --accent:#22d3ee; }
                body { font-family: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); margin: 0; }
                .wrap { max-width: 1100px; margin: 0 auto; padding: 32px 16px; }
                .hero { display:flex; justify-content:space-between; align-items:center; gap:16px; }
                .title { font-size: 28px; font-weight: 700; }
                .muted { color: var(--muted); }
                .btn { background: var(--accent); color:#00303a; border:0; padding:10px 14px; border-radius:8px; font-weight:600; text-decoration:none; }
                .card { background: var(--card); border:1px solid #1f2937; border-radius: 12px; padding: 16px; margin-top: 20px; }
                a { color: var(--accent); }
            </style>
        </head>
        <body>
            <div class="wrap">
                <div class="hero">
                    <div>
                        <div class="title">Honeypot activo</div>
                        <div class="muted">Explora los accesos en el <a href="/dashboard">dashboard</a>.</div>
                    </div>
                    <a class="btn" href="/dashboard">Abrir dashboard</a>
                </div>
                <div class="card">
                    <div class="muted">API: <code>/api/logs?limit=200&ip=1.2.3.4&method=GET&path_contains=admin</code></div>
                </div>
            </div>
        </body>
        </html>
        """
    )

# JSON API to retrieve logs without changing types
@app.route('/api/logs')
def api_logs():
    try:
        limit = int(request.args.get('limit', 200))
    except ValueError:
        limit = 200
    ip_f = request.args.get('ip')
    method_f = request.args.get('method')
    path_contains = request.args.get('path_contains')

    entries = _read_logs(limit=limit)

    def keep(e):
        if ip_f and e.get('ip') != ip_f:
            return False
        if method_f and e.get('method') != method_f:
            return False
        if path_contains and path_contains not in e.get('path', ''):
            return False
        return True

    filtered = [e for e in entries if keep(e)]
    # Return as-is to preserve data types
    return jsonify(filtered)

# Simple dashboard view
@app.route('/dashboard')
def dashboard():
    return render_template_string(
        """
        <!doctype html>
        <html lang="es">
        <head>
            <meta charset="utf-8" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <title>Honeypot Dashboard</title>
            <style>
                :root { --bg:#0b1220; --panel:#0f172a; --muted:#94a3b8; --text:#e5e7eb; --accent:#22d3ee; --table:#111827; }
                body { margin:0; font-family: Inter, ui-sans-serif, system-ui; background: var(--bg); color: var(--text); }
                .wrap { max-width: 1200px; margin: 0 auto; padding: 24px; }
                h1 { margin: 0 0 12px; font-size: 24px; }
                .controls { display:flex; gap:12px; flex-wrap:wrap; margin-bottom: 16px; }
                .input { background: var(--panel); color: var(--text); border:1px solid #1f2937; border-radius:8px; padding:8px 10px; }
                .btn { background: var(--accent); color:#00303a; border:0; padding:8px 12px; border-radius:8px; font-weight:600; cursor:pointer; }
                table { width:100%; border-collapse: collapse; background: var(--table); border-radius: 12px; overflow: hidden; }
                th, td { text-align:left; padding:10px; border-bottom:1px solid #1f2937; vertical-align: top; }
                th { position: sticky; top:0; background:#0f1b33; }
                .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
                .muted { color: var(--muted); }
                .pill { display:inline-block; padding:2px 6px; border-radius:999px; background:#0ea5e9; color:#002233; font-weight:700; font-size:12px; }
                .grid { display:grid; grid-template-columns: 1fr 1fr; gap: 16px; }
                @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
                .scroll { max-height: 60vh; overflow: auto; }
                details { background: #0f172a; border:1px solid #1f2937; border-radius:8px; padding:8px 10px; }
                summary { cursor:pointer; }
            </style>
        </head>
        <body>
            <div class="wrap">
                <h1>Honeypot Dashboard</h1>
                <div class="controls">
                    <input id="ip" class="input" placeholder="Filtrar por IP" />
                    <input id="path" class="input" placeholder="Buscar en path (p.ej. admin)" />
                    <select id="method" class="input">
                        <option value="">Método (todos)</option>
                        <option>GET</option>
                        <option>POST</option>
                        <option>PUT</option>
                        <option>DELETE</option>
                        <option>PATCH</option>
                        <option>HEAD</option>
                        <option>OPTIONS</option>
                    </select>
                    <input id="limit" class="input" type="number" min="1" max="1000" value="200" />
                    <button class="btn" onclick="loadLogs()">Actualizar</button>
                </div>

                <div class="scroll">
                    <table>
                        <thead>
                            <tr>
                                <th>Fecha (UTC)</th>
                                <th>IP</th>
                                <th>Método</th>
                                <th>Path</th>
                                <th>Agente</th>
                                <th>Detalle</th>
                            </tr>
                        </thead>
                        <tbody id="tbody"></tbody>
                    </table>
                </div>
            </div>

            <script>
                async function loadLogs() {
                    const ip = document.getElementById('ip').value.trim();
                    const method = document.getElementById('method').value.trim();
                    const path = document.getElementById('path').value.trim();
                    const limit = document.getElementById('limit').value || 200;
                    const params = new URLSearchParams();
                    if (ip) params.set('ip', ip);
                    if (method) params.set('method', method);
                    if (path) params.set('path_contains', path);
                    if (limit) params.set('limit', limit);
                    const res = await fetch('/api/logs?' + params.toString());
                    const data = await res.json();
                    const tbody = document.getElementById('tbody');
                    tbody.innerHTML = '';
                    for (const e of data) {
                        const tr = document.createElement('tr');
                        tr.innerHTML = `
                            <td class="mono">${e.timestamp || ''}</td>
                            <td class="mono">${e.ip || ''}:${e.port ?? ''}</td>
                            <td><span class="pill">${e.method || ''}</span></td>
                            <td class="mono">${e.path || ''}</td>
                            <td class="mono">${e.browser || ''}<br><span class="muted">${e.user_agent || ''}</span></td>
                            <td>
                                <details>
                                    <summary>Ver headers y data</summary>
                                    <div class="grid">
                                        <div>
                                            <div class="muted">Headers</div>
                                            <pre class="mono" style="white-space: pre-wrap;">${JSON.stringify(e.headers || {}, null, 2)}</pre>
                                        </div>
                                        <div>
                                            <div class="muted">Data</div>
                                            <pre class="mono" style="white-space: pre-wrap;">${JSON.stringify(e.data || {}, null, 2)}</pre>
                                        </div>
                                    </div>
                                </details>
                            </td>
                        `;
                        tbody.appendChild(tr);
                    }
                }
                loadLogs();
            </script>
        </body>
        </html>
        """
    )

# Catch-all route for all HTTP methods (placed after specific routes so they work)
@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'])
def catch_all(path):
    # Do not hijack our own endpoints
    if path.startswith('api/') or path == 'dashboard':
        # Let Flask routing handle these (should not reach here if order works)
        return jsonify({'error': 'Not Found'}), 404

    # Log the connection attempt
    data = None
    if request.method in ['POST', 'PUT', 'PATCH']:
        data = request.get_json(silent=True) or request.form.to_dict() or {str(k): str(v) for k, v in request.files.items()}
    
    log_connection(
        ip=request.remote_addr,
        port=request.environ.get('SERVER_PORT', 80),
        user_agent=request.headers.get('User-Agent', 'No User-Agent'),
        path=f"/{path}",
        method=request.method,
        headers=dict(request.headers),
        data=data
    )
    
    # Return a fake response
    return jsonify({
        'status': 'success',
        'message': 'Request processed',
        'server': 'Apache/2.4.41 (Ubuntu)'
    }), 200

def start_honeypot(host='0.0.0.0', port=5000):
    """Start the honeypot server."""
    print(f"[+] Starting honeypot on {host}:{port}")
    print(f"[+] Logging to {os.path.abspath(LOG_FILE)}")
    print("[!] WARNING: This is a honeypot. Do not expose to the internet without proper security measures.")
    
    app.run(host=host, port=port, debug=False)

if __name__ == '__main__':
    start_honeypot(port=5000)
