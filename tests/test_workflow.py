import csv,shutil,tempfile,unittest,subprocess,sys,json,threading,http.client,re,sqlite3
from pathlib import Path
from urllib.parse import urlencode
from unittest.mock import patch
from accessreview.core import reconcile,ingest,rows,decide,export,write_new,ReviewError,connect
from accessreview.web import make_server
ROOT=Path(__file__).resolve().parents[1]
AS_OF="2026-12-30"
class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name);self.src=self.path/"sources";shutil.copytree(ROOT/"examples",self.src)
        self.db=self.path/"review.sqlite";self.result=reconcile(self.src,AS_OF)
    def tearDown(self):self.tmp.cleanup()
    def f(self,code):return next(f for f in self.result["findings"] if f["code"]==code)
    def run_ingest(self):return ingest(self.db,self.result)
    def append(self,file,line):
        with (self.src/file).open("a",encoding="utf-8") as f:f.write(line+"\n")
    def replace(self,file,a,b):
        p=self.src/file;p.write_text(p.read_text().replace(a,b),encoding="utf-8")
    def test_connection_closed_and_rollback(self):
        with connect(self.db) as db:
            self.assertEqual(db.execute("SELECT 1").fetchone()[0],1)
        with self.assertRaises(sqlite3.ProgrammingError):db.execute("SELECT 1")
        with self.assertRaises(ReviewError):
            with connect(self.db) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("INSERT INTO runs VALUES(?,?,?,?)",("X",AS_OF,"{}","{}"))
                raise ReviewError("rejected")
        with self.assertRaises(sqlite3.ProgrammingError):db.execute("SELECT 1")
        with connect(self.db) as reopened:
            self.assertEqual(reopened.execute("SELECT count(*) FROM runs").fetchone()[0],0)
        self.db.unlink()
        self.assertFalse(self.db.exists())
    def test_exact_fixture(self):
        c=self.result["counts"]
        self.assertEqual((c["employees"],c["accounts"],c["grants"],c["exceptions"],c["findings"],c["active_exception_grants"]),(8,11,15,3,10,1))
        self.assertEqual(c["by_severity"],{"critical":1,"high":6,"medium":3})
        self.assertEqual(len(c["by_code"]),10)
    def test_deterministic(self):self.assertEqual(self.result,reconcile(self.src,AS_OF))
    def test_term_disabled_not_flagged(self):
        self.assertEqual([f["account_id"] for f in self.result["findings"] if f["code"]=="TERMINATED_ACTIVE_ACCOUNT"],["A001"])
    def test_transfer(self):self.assertEqual((self.f("TRANSFER_RESIDUAL_ACCESS")["account_id"],self.f("TRANSFER_RESIDUAL_ACCESS")["entitlement"]),("A002","SalesRead"))
    def test_active_exception_suppresses(self):self.assertFalse(any(f["account_id"]=="A007" and f["entitlement"]=="Admin" for f in self.result["findings"]))
    def test_expiry_inclusive(self):
        self.replace("exceptions.csv","2026-12-15","2026-12-30")
        r=reconcile(self.src,AS_OF)
        self.assertNotIn("EXPIRED_EXCEPTION",r["counts"]["by_code"])
        self.assertEqual(r["counts"]["active_exception_grants"],2)
    def test_future_exception_not_active(self):
        self.replace("exceptions.csv","APP02,2026-12-01","APP02,2027-01-01")
        r=reconcile(self.src,AS_OF)
        self.assertTrue(any(f["account_id"]=="A007" and f["code"]=="EXCESS_ACCESS" and f["entitlement"]=="Admin" for f in r["findings"]))
    def test_terminated_override_exception(self):
        self.append("exceptions.csv","E001,CRM,SalesRead,APP05,2026-12-01,2027-12-31")
        self.assertIn("TERMINATED_ACTIVE_ACCOUNT",reconcile(self.src,AS_OF)["counts"]["by_code"])
    def test_unknown_role_no_revocation(self):
        self.assertEqual([f["code"] for f in self.result["findings"] if f["employee_id"]=="E007"],["UNKNOWN_ROLE"])
    def test_missing_access_disabled_account(self):self.assertEqual(self.f("MISSING_REQUIRED_ACCESS")["employee_id"],"E004")
    def test_no_false_missing_when_enabled_alternate_account(self):
        self.append("accounts.csv","A012,E004,HRIS,yes");self.append("grants.csv","A012,HRRead,2026-12-30")
        self.assertNotIn("MISSING_REQUIRED_ACCESS",reconcile(self.src,AS_OF)["counts"]["by_code"])
    def test_orphan_unmapped(self):
        self.assertEqual(self.f("ORPHAN_ACTIVE_ACCOUNT")["account_id"],"A009")
        self.assertEqual(self.f("UNMAPPED_GRANT")["account_id"],"A999")
        self.assertEqual(self.f("UNMAPPED_EXCEPTION")["employee_id"],"E999")
    def test_leave_advisory(self):self.assertEqual(self.f("LEAVE_ACTIVE_ACCOUNT")["proposed_action"],"REVIEW_LEAVE_ACCESS")
    def test_duplicate_rejected(self):
        self.append("accounts.csv","A001,E001,CRM,no")
        with self.assertRaises(ReviewError):reconcile(self.src,AS_OF)
    def test_invalid_header(self):
        self.replace("accounts.csv","account_id","id")
        with self.assertRaises(ReviewError):reconcile(self.src,AS_OF)
    def test_invalid_enum(self):
        self.replace("accounts.csv","CRM,yes","CRM,unknown")
        with self.assertRaises(ReviewError):reconcile(self.src,AS_OF)
    def test_future_effective(self):
        self.replace("employees.csv","2026-12-20","2027-01-01")
        with self.assertRaises(ReviewError):reconcile(self.src,AS_OF)
    def test_future_grant(self):
        self.replace("grants.csv","2026-09-01","2027-01-01")
        with self.assertRaises(ReviewError):reconcile(self.src,AS_OF)
    def test_invalid_exception_dates(self):
        self.replace("exceptions.csv","2026-12-15","2026-10-15")
        with self.assertRaises(ReviewError):reconcile(self.src,AS_OF)
    def test_findings_bound(self):
        with patch("accessreview.core.MAX_FINDINGS",3):
            with self.assertRaises(ReviewError):reconcile(self.src,AS_OF)
    def test_empty_policy_fails(self):
        (self.src/"policy.csv").write_text("role,system,entitlement,required\n")
        with self.assertRaises(ReviewError):reconcile(self.src,AS_OF)
    def test_idempotent_import_preserves_review(self):
        self.assertTrue(self.run_ingest()["created"])
        f=self.f("TERMINATED_ACTIVE_ACCOUNT")
        decide(self.db,f["finding_id"],0,"REV01","approve","Verified lifecycle record")
        self.assertFalse(self.run_ingest()["created"])
        self.assertEqual(rows(self.db,status="approve")["findings"][0]["revision"],1)
    def test_new_snapshot_not_carry_review(self):
        self.run_ingest();f=self.f("TERMINATED_ACTIVE_ACCOUNT")
        decide(self.db,f["finding_id"],0,"REV01","approve","Verified")
        other=reconcile(self.src,"2026-12-31");ingest(self.db,other)
        self.assertNotEqual(other["run_id"],self.result["run_id"])
        self.assertEqual(len(rows(self.db,status="approve")["findings"]),0)
        self.assertEqual(len(rows(self.db,self.result["run_id"],"approve")["findings"]),1)
    def test_wrong_revision_rejected(self):
        self.run_ingest();f=self.f("TERMINATED_ACTIVE_ACCOUNT")
        decide(self.db,f["finding_id"],0,"REV01","approve","Verified")
        with self.assertRaises(ReviewError):decide(self.db,f["finding_id"],0,"REV02","waive","Stale")
    def test_approval_advisory_only(self):
        self.run_ingest()
        with self.assertRaises(ReviewError):decide(self.db,self.f("UNKNOWN_ROLE")["finding_id"],0,"REV01","approve","No")
    def test_export_latest_approval_and_audit(self):
        self.run_ingest();a=self.f("TERMINATED_ACTIVE_ACCOUNT")["finding_id"];b=self.f("TRANSFER_RESIDUAL_ACCESS")["finding_id"]
        decide(self.db,a,0,"REV01","approve","Evidence reviewed")
        decide(self.db,b,0,"REV01","approve","Role changed")
        decide(self.db,a,1,"REV02","defer","Await source refresh")
        e=export(self.db);self.assertFalse(e["execution_performed"])
        self.assertEqual([i["finding_id"] for i in e["approved_requests"]],[b])
        self.assertEqual(len(e["audit"]),3)
        self.assertTrue(e["approved_requests"][0]["request_only"])
    def test_reason_required(self):
        self.run_ingest()
        for reason in ("","x"*501,"a\nb"):
            with self.assertRaises(ReviewError):decide(self.db,self.f("TERMINATED_ACTIVE_ACCOUNT")["finding_id"],0,"REV01","approve",reason)
    def test_atomic_export_no_overwrite(self):
        self.run_ingest();p=self.path/"export.json";write_new(p,export(self.db));before=p.read_bytes()
        with self.assertRaises(ReviewError):write_new(p,{"wrong":True})
        self.assertEqual(p.read_bytes(),before)
    def test_concurrent_review_one_winner(self):
        self.run_ingest();fid=self.f("TERMINATED_ACTIVE_ACCOUNT")["finding_id"];answers=[]
        def action(n):
            try:decide(self.db,fid,0,"REV"+str(n),"approve","Verified");answers.append(True)
            except ReviewError:answers.append(False)
        threads=[threading.Thread(target=action,args=(n,)) for n in range(2)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertEqual(sorted(answers),[False,True])
        self.assertEqual(len(export(self.db)["audit"]),1)
    def test_actual_cli_process(self):
        def run(*a):return subprocess.run([sys.executable,"-m","accessreview","--db",str(self.db),*map(str,a)],capture_output=True,text=True,cwd=ROOT)
        self.assertEqual(run("ingest",self.src,"--as-of",AS_OF).returncode,0)
        result=run("list","--status","pending");view=json.loads(result.stdout);self.assertEqual(len(view["findings"]),10)
        f=self.f("TERMINATED_ACTIVE_ACCOUNT")
        r=run("decide",f["finding_id"],"--revision","0","--reviewer","REV01","--decision","approve","--reason","Confirmed")
        self.assertEqual(r.returncode,0);out=self.path/"export.json"
        self.assertEqual(run("export","--out",out).returncode,0)
        self.assertEqual(len(json.loads(out.read_text())["approved_requests"]),1)
        self.assertEqual(run("export","--out",out).returncode,2)
    def test_http_flow_and_security(self):
        self.run_ingest();server=make_server(self.db,0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        port=server.server_address[1];origin=f"http://127.0.0.1:{port}"
        def request(method,path,body=None,headers=None):
            conn=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
            conn.request(method,path,body,headers or {});res=conn.getresponse();result=res.status,res.read().decode(),dict(res.getheaders());conn.close();return result
        try:
            status,page,h=request("GET","/");self.assertEqual(status,200);self.assertIn("TERMINATED ACTIVE ACCOUNT",page);self.assertIn("frame-ancestors 'none'",h["Content-Security-Policy"])
            csrf=re.search('name="csrf" value="([^"]+)"',page).group(1)
            self.assertEqual(request("GET","/",headers={"Host":"untrusted.example"})[0],403)
            f=self.f("TERMINATED_ACTIVE_ACCOUNT")
            p={"csrf":csrf,"finding_id":f["finding_id"],"revision":"0","reviewer":"REV01","decision":"approve","reason":"<script>literal</script>","run":self.result["run_id"]}
            headers={"Content-Type":"application/x-www-form-urlencoded","Origin":origin}
            self.assertEqual(request("POST","/decide",urlencode(p),{"Content-Type":headers["Content-Type"],"Origin":"http://untrusted.example"})[0],403)
            self.assertEqual(request("POST","/decide",urlencode({**p,"csrf":"bad"}),headers)[0],403)
            status,page,_=request("POST","/decide",urlencode(p),headers);self.assertEqual(status,200);self.assertIn("Review saved: approve",page);self.assertNotIn("<script>literal",page)
            self.assertEqual(request("POST","/decide",urlencode(p),headers)[0],409)
            code,data,h=request("GET","/download")
            self.assertEqual(code,200);self.assertEqual(len(json.loads(data)["approved_requests"]),1);self.assertIn("attachment",h["Content-Disposition"])
            self.assertIn("1 shown",request("GET","/?status=approve")[1])
        finally:server.shutdown();server.server_close();thread.join()
if __name__=="__main__": unittest.main()
