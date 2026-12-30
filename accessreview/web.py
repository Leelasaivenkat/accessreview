"""Local reviewer queue: no external network, strict host/origin and CSRF."""
import html,json,secrets
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlparse,parse_qs,urlencode
from .core import rows,decide,export,ReviewError
def esc(v):return html.escape(str(v),quote=True)
CSS="""
:root{font-family:system-ui,sans-serif;color:#172b3a;background:#eff4f8}*{box-sizing:border-box}
body{margin:0}header{background:#122d3c;color:white;padding:42px max(5vw,22px) 65px}header small{color:#80ded1;text-transform:uppercase;letter-spacing:2px;font-weight:700}
h1{margin:9px 0 8px;font-size:clamp(31px,5vw,48px)}header p{max-width:760px;margin:0;color:#c5d5dd}main{max-width:1450px;padding:26px max(3vw,20px);margin:auto}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-top:-47px}.card{background:white;border:1px solid #dfe7ef;border-radius:16px;padding:19px;box-shadow:0 8px 24px #2b405910}
.metric{font-size:29px;font-weight:800;margin:4px 0}.eyebrow{color:#4d6575;font-size:12px;text-transform:uppercase;letter-spacing:.9px}
section{background:white;border:1px solid #dfe7ef;border-radius:16px;padding:20px;margin-top:18px}.filters{display:flex;align-items:end;flex-wrap:wrap;gap:12px;justify-content:space-between}h2{margin:0 0 9px}.muted{color:#637989;font-size:13px}
a{color:#087a70}button,.button{border:0;background:#097e73;color:white;font-weight:700;border-radius:9px;padding:10px 14px;cursor:pointer;text-decoration:none;font-size:13px;display:inline-block}
button.secondary{background:#e5eef3;color:#244154}form{margin:0}input,select{font:inherit;padding:9px;border:1px solid #becdd6;border-radius:8px;background:white;color:#172b3a;min-width:0}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:14px 10px;border-bottom:1px solid #e4ebf0;text-align:left;vertical-align:top}th{font-size:11px;color:#637989;text-transform:uppercase;letter-spacing:.6px}
.badge{display:inline-block;padding:4px 8px;border-radius:999px;font-weight:700;font-size:11px;white-space:nowrap}.critical{background:#ffe5e7;color:#9b2532}.high{background:#ffe8d5;color:#90510e}.medium{background:#e1edf9;color:#215779}.pending{background:#f0f3f7;color:#526879}.approve{background:#dcf5e9;color:#136347}.waive,.defer{background:#f5ead9;color:#8a5a11}
.review{display:grid;grid-template-columns:1fr 1fr;gap:6px;min-width:220px}.review input,.review button{grid-column:1/-1}.overflow{overflow:auto}.notice{border-left:4px solid #077c72;background:#e8f7f3;padding:14px;border-radius:9px;margin:18px 0}.error{border-left-color:#a32e3a;background:#fbe9ea}
footer{padding:20px 0;color:#5f7586;font-size:13px}@media(max-width:750px){.metrics{grid-template-columns:repeat(2,1fr)}header{padding-bottom:50px}main{padding-top:10px}.metric{font-size:23px}section{padding:12px}}
"""
def dashboard(db,run,status,csrf,msg="",error=False):
    v=rows(db,run); all_items=v["findings"]; items=[i for i in all_items if not status or i["status"]==status]
    critical=sum(f["severity"]=="critical" for f in all_items); pending=sum(f["status"]=="pending" for f in all_items); approved=sum(f["status"]=="approve" for f in all_items)
    cards=[("Findings",len(all_items)),("Critical",critical),("Pending review",pending),("Approved requests",approved)]
    cardhtml="".join(f'<div class="card"><div class="eyebrow">{label}</div><div class="metric">{n}</div></div>' for label,n in cards)
    runopts="".join(f'<option value="{esc(r["run_id"])}" {"selected" if r["run_id"]==v["run_id"] else ""}>{esc(r["as_of"])} • {esc(r["run_id"][:10])}</option>' for r in v["runs"])
    options="".join(f'<option value="{s}" {"selected" if status==s else ""}>{s or "All statuses"}</option>' for s in ("","pending","approve","waive","defer"))
    notice=f'<div class="notice {"error" if error else ""}" role="status">{esc(msg)}</div>' if msg else ""
    body=[]
    for f in items:
        fid=f["finding_id"]; act=f["proposed_action"]
        choices="".join(f'<option value="{k}">{label}</option>' for k,label in (("defer","Investigate / defer"),("waive","Waive with reason"),("approve","Approve request")) if k!="approve" or act in ("REQUEST_DISABLE","REQUEST_REVOKE"))
        fields=f'<input type="hidden" name="csrf" value="{esc(csrf)}"><input type="hidden" name="finding_id" value="{esc(fid)}"><input type="hidden" name="revision" value="{f["revision"]}"><input type="hidden" name="run" value="{esc(v["run_id"])}">'
        body.append(f'<tr><td><span class="badge {esc(f["severity"])}">{esc(f["severity"].upper())}</span><br><strong>{esc(f["code"].replace("_"," "))}</strong><br><span class="muted">{esc(fid)}</span></td><td>{esc(f["employee_id"] or "—")}<br><span class="muted">{esc(f["account_id"] or "No account")} · {esc(f["system"] or "—")}<br>{esc(f["entitlement"] or "—")}</span></td><td>{esc(f["detail"])}<br><span class="muted">{esc(act)}</span></td><td><span class="badge {esc(f["status"])}">{esc(f["status"])}</span><br><span class="muted">Revision {f["revision"]}</span></td><td><form method="post" action="/decide" class="review">{fields}<input name="reviewer" required maxlength="96" placeholder="Reviewer ID" aria-label="Reviewer ID"><select name="decision" aria-label="Decision">{choices}</select><input name="reason" required maxlength="500" placeholder="Reason (no secrets)" aria-label="Decision reason"><button>Save review</button></form></td></tr>')
    if not body:body=["<tr><td colspan='5'>No findings match this filter.</td></tr>"]
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>AccessReview · Reviewer desk</title><style>{CSS}</style><header><small>HR × IT Governance</small><h1>AccessReview</h1><p>Reconcile lifecycle snapshots, inspect mismatches and record advisory remediation approvals. This tool never changes real accounts.</p></header><main><div class="metrics">{cardhtml}</div>{notice}<section><div class="filters"><div><h2>Review queue</h2><p class="muted">As of {esc(v["as_of"])} · Evidence run {esc(v["run_id"][:12])} · {len(items)} shown</p></div><form method="get"><label>Run <select name="run">{runopts}</select></label> <label>Status <select name="status">{options}</select></label> <button class="secondary">Filter</button></form><a class="button" href="/download?{esc(urlencode({"run":v["run_id"]}))}">Download request + audit JSON</a></div></section><section class="overflow"><table><thead><tr><th>Finding</th><th>Identity / resource</th><th>Evidence summary</th><th>Status</th><th>Review decision</th></tr></thead><tbody>{"".join(body)}</tbody></table></section><footer>Local prototype · Pseudonymous snapshots only · Approval is advisory, not execution · No network integrations · Recheck source and policy before acting.</footer></main></html>"""
def make_server(db,port=8765):
    csrf=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def send_data(self,data,status=200,ctype="text/html; charset=utf-8",filename=None):
            raw=data.encode("utf-8")
            self.send_response(status);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(raw)))
            self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Referrer-Policy","no-referrer")
            if filename:self.send_header("Content-Disposition",f'attachment; filename="{filename}"')
            self.end_headers();self.wfile.write(raw)
        def host_ok(self):
            port=self.server.server_address[1]
            return self.headers.get("Host") in {f"127.0.0.1:{port}",f"localhost:{port}"}
        def do_GET(self):
            if not self.host_ok():return self.send_data("Host not allowed",403,"text/plain")
            u=urlparse(self.path);q=parse_qs(u.query);run=q.get("run",[None])[0];status=q.get("status",[""])[0]
            if status not in ("","pending","approve","waive","defer"):return self.send_data("Invalid status",400,"text/plain")
            try:
                if u.path=="/":return self.send_data(dashboard(db,run,status,csrf))
                if u.path=="/download":return self.send_data(json.dumps(export(db,run),indent=2),ctype="application/json; charset=utf-8",filename="accessreview-requests.json")
                return self.send_data("Not found",404,"text/plain")
            except ReviewError as e:return self.send_data(esc(e),400)
        def do_POST(self):
            if not self.host_ok():return self.send_data("Host not allowed",403,"text/plain")
            if self.path!="/decide":return self.send_data("Not found",404,"text/plain")
            port=self.server.server_address[1]
            if self.headers.get("Origin") not in {f"http://127.0.0.1:{port}",f"http://localhost:{port}"}:return self.send_data("Origin not allowed",403,"text/plain")
            if self.headers.get("Content-Type","").split(";")[0]!="application/x-www-form-urlencoded":return self.send_data("Invalid form",400,"text/plain")
            try:
                length=int(self.headers.get("Content-Length","0"))
                if not 0<length<=8192:raise ValueError()
                p=parse_qs(self.rfile.read(length).decode("utf-8"),strict_parsing=True,keep_blank_values=True)
                if set(p)!={"csrf","finding_id","revision","reviewer","decision","reason","run"} or any(len(v)!=1 for v in p.values()):raise ValueError()
                p={k:v[0] for k,v in p.items()}
            except (UnicodeError,ValueError):return self.send_data("Invalid or oversized form",400,"text/plain")
            if not secrets.compare_digest(p["csrf"],csrf):return self.send_data("Invalid CSRF token",403,"text/plain")
            try:
                v=rows(db,p["run"])
                if not any(f["finding_id"]==p["finding_id"] for f in v["findings"]):raise ReviewError("Finding is not in this run.")
                result=decide(db,p["finding_id"],int(p["revision"]),p["reviewer"],p["decision"],p["reason"])
                return self.send_data(dashboard(db,p["run"],"",csrf,f"Review saved: {result['decision']} (revision {result['revision']}). No account change."))
            except (ReviewError,ValueError) as e:return self.send_data(dashboard(db,None,"",csrf,str(e),True),409)
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler);server.daemon_threads=True
    return server
def serve(db,port):
    if not 1<=port<=65535:raise ReviewError("Port out of range.")
    rows(db)
    server=make_server(db,port)
    print(f"AccessReview: http://127.0.0.1:{server.server_address[1]} (local only; Ctrl+C to stop)")
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
