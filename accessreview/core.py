"""Strict input reconciliation; advisory findings, never account changes."""
from __future__ import annotations
import csv, datetime as dt, hashlib, io, json, re, sqlite3, os, tempfile
from pathlib import Path
from collections import defaultdict, Counter
from contextlib import contextmanager
SCHEMA = {
 "employees.csv": ("employee_id","status","role","previous_role","effective_date"),
 "accounts.csv": ("account_id","employee_id","system","enabled"),
 "grants.csv": ("account_id","entitlement","granted_date"),
 "policy.csv": ("role","system","entitlement","required"),
 "exceptions.csv": ("employee_id","system","entitlement","approved_by","starts","expires"),
}
TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$")
MAX_BYTES=8*1024*1024; MAX_ROWS=50000; MAX_FINDINGS=10000
DECISIONS=("approve","waive","defer")
class ReviewError(Exception): pass
def hash_bytes(b): return hashlib.sha256(b).hexdigest()
def canonical(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True)
def date(value,field):
    try:
        d=dt.date.fromisoformat(value)
        if d.isoformat()!=value: raise ValueError()
        return d
    except ValueError: raise ReviewError(f"Invalid ISO date in {field}.") from None

def token(value,field,empty=False):
    if not (empty and value=="") and not TOKEN.fullmatch(value):
        raise ReviewError(f"Invalid identifier in {field}. Use short non-personal IDs.")
    return value

def load(path,fields):
    try:
        with path.open("rb") as f: b=f.read(MAX_BYTES+1)
        if len(b)>MAX_BYTES: raise ReviewError("Input too large.")
        reader=csv.reader(io.StringIO(b.decode("utf-8-sig"),newline=""),strict=True)
        if tuple(next(reader))!=tuple(fields): raise ReviewError(f"Unexpected header in {path.name}.")
        rows=[]
        for i,row in enumerate(reader,2):
            if i>MAX_ROWS+1: raise ReviewError("Input row limit exceeded.")
            if len(row)!=len(fields): raise ReviewError(f"Ragged row in {path.name}, record {i}.")
            rows.append(dict(zip(fields,row)))
        return rows,hash_bytes(b)
    except (OSError,UnicodeError,csv.Error,StopIteration):
        raise ReviewError(f"Cannot read valid UTF-8 CSV: {path.name}.") from None

def unique(rows,fields,name):
    mapping={}
    for row in rows:
        key=tuple(row[f] for f in fields)
        if key in mapping: raise ReviewError(f"Duplicate key in {name}.")
        mapping[key]=row
    return mapping

def reconcile(folder,as_of):
    at=date(as_of,"as_of")
    data={}; sources={}
    for name,fields in SCHEMA.items():
        data[name],sources[name]=load(Path(folder)/name,fields)
    emp,acc,grants,policy,exceptions=[data[name] for name in SCHEMA]
    for e in emp:
        for f in ("employee_id","role"): token(e[f],f)
        token(e["previous_role"],"previous_role",True)
        if e["status"] not in ("active","terminated","leave"): raise ReviewError("Unknown employment status.")
        if date(e["effective_date"],"effective_date")>at: raise ReviewError("Future effective employee record; provide a true as-of snapshot.")
    for a in acc:
        for f in ("account_id","system"): token(a[f],f)
        token(a["employee_id"],"employee_id",True)
        if a["enabled"] not in ("yes","no"): raise ReviewError("Enabled must be yes or no.")
    for g in grants:
        for f in ("account_id","entitlement"): token(g[f],f)
        if date(g["granted_date"],"granted_date")>at: raise ReviewError("Future grant; provide a true as-of snapshot.")
    for p in policy:
        for f in ("role","system","entitlement"): token(p[f],f)
        if p["required"] not in ("yes","no"): raise ReviewError("Policy required must be yes/no.")
    for x in exceptions:
        for f in ("employee_id","system","entitlement","approved_by"):token(x[f],f)
        start=date(x["starts"],"starts"); end=date(x["expires"],"expires")
        if end<start: raise ReviewError("Exception expires before start.")
    E={k[0]:v for k,v in unique(emp,["employee_id"],"employees").items()}
    A={k[0]:v for k,v in unique(acc,["account_id"],"accounts").items()}
    G=unique(grants,["account_id","entitlement"],"grants")
    P=unique(policy,["role","system","entitlement"],"policy")
    X=unique(exceptions,["employee_id","system","entitlement"],"exceptions")
    known_roles={p["role"] for p in policy}
    # Empty employee or policy is too dangerous: avoid broad erroneous recommendations.
    if not E or not P: raise ReviewError("Employee and policy snapshots must contain records.")
    grants_by_account=defaultdict(set)
    for account,ent in G: grants_by_account[account].add(ent)
    allowed_by_role_system=defaultdict(set); required_by_role=defaultdict(list)
    for (role,system,ent),p in P.items():
        allowed_by_role_system[role,system].add(ent)
        if p["required"]=="yes": required_by_role[role].append((system,ent))
    run=hash_bytes(canonical({"version":"1","as_of":as_of,"sources":sources}).encode())
    findings=[]; covered=set(); active_exceptions=set()
    def add(code,sev,eid="",aid="",system="",ent="",message="",action="INVESTIGATE"):
        if len(findings)>=MAX_FINDINGS: raise ReviewError("Finding limit exceeded; split into independently scoped snapshots.")
        key={"code":code,"employee_id":eid,"account_id":aid,"system":system,"entitlement":ent}
        fid=hash_bytes(canonical({"run":run,**key}).encode())[:24]
        findings.append({"finding_id":fid,**key,"severity":sev,"detail":message,"proposed_action":action})
    for aid,a in sorted(A.items()):
        eid=a["employee_id"]; sys=a["system"]; e=E.get(eid)
        if a["enabled"]=="no":
            continue
        if not e:
            add("ORPHAN_ACTIVE_ACCOUNT","high",eid,aid,sys,message="Enabled account has no matching employee; service/shared accounts need separate inventory.",action="VERIFY_OWNER")
            continue
        if e["status"]=="terminated":
            add("TERMINATED_ACTIVE_ACCOUNT","critical",eid,aid,sys,message="Enabled account mapped to terminated employee.",action="REQUEST_DISABLE")
            continue
        if e["status"]=="leave":
            add("LEAVE_ACTIVE_ACCOUNT","medium",eid,aid,sys,message="Leave status requires organization-specific policy decision; do not assume revoke.",action="REVIEW_LEAVE_ACCESS")
            continue
        if e["role"] not in known_roles:
            # One finding per employee, added below; do not suggest mass revocation.
            continue
        permitted=allowed_by_role_system[e["role"],sys]
        actual=grants_by_account[aid]
        for ent in sorted(actual):
            covered.add((eid,sys,ent))
            if ent in permitted: continue
            x=X.get((eid,sys,ent))
            if x and date(x["starts"],"starts")<=at<=date(x["expires"],"expires"):
                active_exceptions.add((eid,sys,ent)); continue
            if x and date(x["expires"],"expires")<at:
                add("EXPIRED_EXCEPTION","high",eid,aid,sys,ent,"Temporary approval expired before snapshot date.","REQUEST_REVOKE")
            elif e["previous_role"] and (e["previous_role"],sys,ent) in P:
                add("TRANSFER_RESIDUAL_ACCESS","high",eid,aid,sys,ent,"Current role does not allow prior role's access.","REQUEST_REVOKE")
            else:
                add("EXCESS_ACCESS","high",eid,aid,sys,ent,"Current role does not authorize this grant; no active exception.","REQUEST_REVOKE")
    for account,ent in sorted(G):
        if account not in A:
            add("UNMAPPED_GRANT","high",aid=account,ent=ent,message="Grant has no matching account record; validate source completeness.",action="INVESTIGATE_SOURCE")
    for eid,e in sorted(E.items()):
        if e["status"]!="active":continue
        if e["role"] not in known_roles:
            add("UNKNOWN_ROLE","high",eid,message="No approved policy exists for role; access cannot be assessed.",action="REQUEST_POLICY_REVIEW")
            continue
        for sys,ent in sorted(required_by_role[e["role"]]):
            if (eid,sys,ent) not in covered:
                add("MISSING_REQUIRED_ACCESS","medium",eid,system=sys,ent=ent,message="Required role access is absent on enabled accounts; confirm need before provisioning.",action="REVIEW_MISSING_ACCESS")
    for (eid,sys,ent),x in sorted(X.items()):
        if eid not in E:
            add("UNMAPPED_EXCEPTION","medium",eid,system=sys,ent=ent,message="Exception references no matching employee.",action="INVESTIGATE_SOURCE")
    findings.sort(key=lambda f:({"critical":0,"high":1,"medium":2}[f["severity"]],f["code"],f["finding_id"]))
    ids=[f["finding_id"] for f in findings]
    if len(ids)!=len(set(ids)): raise ReviewError("Finding identity collision.")
    return {"run_id":run,"as_of":as_of,"sources":sources,"counts":{"employees":len(E),"accounts":len(A),"grants":len(G),"policy_rows":len(P),"exceptions":len(X),"active_exception_grants":len(active_exceptions),"findings":len(findings),"by_code":dict(Counter(f["code"] for f in findings)),"by_severity":dict(Counter(f["severity"] for f in findings))},"findings":findings}

@contextmanager
def connect(path):
    db=sqlite3.connect(path,timeout=15,isolation_level=None)
    try:
        db.row_factory=sqlite3.Row; db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS runs(run_id TEXT PRIMARY KEY, as_of TEXT NOT NULL, sources TEXT NOT NULL, counts TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS findings(finding_id TEXT PRIMARY KEY,run_id TEXT NOT NULL REFERENCES runs, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', revision INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,finding_id TEXT NOT NULL REFERENCES findings, revision INTEGER NOT NULL, reviewer TEXT NOT NULL,decision TEXT NOT NULL,reason TEXT NOT NULL,recorded_at TEXT NOT NULL,UNIQUE(finding_id,revision));
        """)
        with db:
            yield db
    finally:
        db.close()

def ingest(path,result):
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        old=db.execute("SELECT counts FROM runs WHERE run_id=?",(result["run_id"],)).fetchone()
        if old:
            db.execute("COMMIT")
            return {**result["counts"],"run_id":result["run_id"],"created":False}
        db.execute("INSERT INTO runs VALUES(?,?,?,?)",(result["run_id"],result["as_of"],canonical(result["sources"]),canonical(result["counts"])))
        for f in result["findings"]:db.execute("INSERT INTO findings(finding_id,run_id,body) VALUES(?,?,?)",(f["finding_id"],result["run_id"],canonical(f)))
        db.execute("COMMIT")
        return {**result["counts"],"run_id":result["run_id"],"created":True}

def rows(path,run=None,status=None):
    with connect(path) as db:
        runs=[dict(r) for r in db.execute("SELECT * FROM runs ORDER BY rowid DESC")]
        if not runs: raise ReviewError("No review run; ingest snapshots first.")
        run=run or runs[0]["run_id"]
        if not any(r["run_id"]==run for r in runs): raise ReviewError("Unknown run.")
        items=[{**json.loads(r["body"]),"status":r["status"],"revision":r["revision"]} for r in db.execute("SELECT * FROM findings WHERE run_id=? ORDER BY rowid",(run,))]
        if status: items=[i for i in items if i["status"]==status]
        record=next(r for r in runs if r["run_id"]==run)
        return {"run_id":run,"as_of":record["as_of"],"counts":json.loads(record["counts"]),"sources":json.loads(record["sources"]),"findings":items,"runs":[{"run_id":r["run_id"],"as_of":r["as_of"]} for r in runs]}

def decide(path,fid,revision,reviewer,decision,reason):
    token(reviewer,"reviewer")
    if decision not in DECISIONS or type(revision) is not int or revision<0: raise ReviewError("Invalid decision or revision.")
    reason=reason.strip()
    if not reason or len(reason)>500 or any(ord(c)<32 for c in reason): raise ReviewError("Decision requires a one-line reason up to 500 characters.")
    at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        current=db.execute("SELECT * FROM findings WHERE finding_id=?",(fid,)).fetchone()
        if current is None: raise ReviewError("Finding not found.")
        if current["revision"]!=revision: raise ReviewError("Finding changed; refresh and review current revision.")
        body=json.loads(current["body"])
        if decision=="approve" and body["proposed_action"] not in ("REQUEST_DISABLE","REQUEST_REVOKE"):
            raise ReviewError("Investigation/advisory finding cannot be approved for a remediation request.")
        new=revision+1
        db.execute("UPDATE findings SET status=?,revision=? WHERE finding_id=?",(decision,new,fid))
        db.execute("INSERT INTO events(finding_id,revision,reviewer,decision,reason,recorded_at) VALUES(?,?,?,?,?,?)",(fid,new,reviewer,decision,reason,at))
        db.execute("COMMIT")
        return {"finding_id":fid,"decision":decision,"revision":new,"recorded_at":at,"action_executed":False}

def export(path,run=None):
    view=rows(path,run)
    with connect(path) as db:
        # One transaction for latest state and linked audit: re-read all in same snapshot.
        db.execute("BEGIN")
        rec=db.execute("SELECT * FROM runs WHERE run_id=?",(view["run_id"],)).fetchone()
        items=[]; audit=[]
        for r in db.execute("SELECT * FROM findings WHERE run_id=? ORDER BY rowid",(view["run_id"],)):
            body=json.loads(r["body"])
            if r["status"]=="approve":
                ev=db.execute("SELECT * FROM events WHERE finding_id=? AND revision=?",(r["finding_id"],r["revision"])).fetchone()
                items.append({**body,"reviewed_revision":r["revision"],"reviewer":ev["reviewer"],"reason":ev["reason"],"request_only":True})
            audit.extend(dict(ev) for ev in db.execute("SELECT * FROM events WHERE finding_id=? ORDER BY revision",(r["finding_id"],)))
        db.execute("COMMIT")
    return {"format":"accessreview-advisory-v1","run_id":view["run_id"],"as_of":rec["as_of"],"source_sha256":json.loads(rec["sources"]),"execution_performed":False,"approved_requests":items,"audit":audit}

def write_new(path,content):
    path=Path(path); tmp=None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent,prefix=".accessreview-",delete=False) as f:
            tmp=f.name; f.write((json.dumps(content,indent=2,sort_keys=True)+"\n").encode());f.flush();os.fsync(f.fileno())
        os.link(tmp,path)
    except FileExistsError:raise ReviewError("Output already exists; no overwrite.") from None
    except OSError:raise ReviewError("Cannot create export safely; check path and hard-link support.") from None
    finally:
        if tmp:
            try:os.unlink(tmp)
            except OSError:pass
