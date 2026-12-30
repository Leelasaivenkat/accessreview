# AccessReview

**Find offboarding and transfer access mismatches before they are missed.**

AccessReview is a local, dependency-free HR/IT reviewer workspace. It reconciles employee lifecycle, account, entitlement, role-policy and approved exception snapshots; produces a deterministic review queue; and exports only explicit advisory remediation approvals. It never connects to identity providers, disables accounts, revokes grants or sends customer data.

## Watch the real workflow

[![Actual narrated demo](docs/preview.png)](docs/demo.mp4)

[Watch/download the captured CLI demo](docs/demo.mp4) · [Read the capture transcript](docs/demo-transcript.txt) · [Verification results](docs/VERIFICATION.md)

## Why this matters

[CISA's 2024 advisory on a compromised former employee account](https://www.cisa.gov/sites/default/files/2024-02/aa24-046a-threat-actor-leverages-compromised%20account-of%20former-employee.pdf) documents a real example of why lifecycle account checks matter. [NIST SP 800-171r3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/800-171r3/NIST.SP.800-171r3.html) includes protections related to personnel termination and transfers. This project implements an offline review aid inspired by those operational needs; it is neither a certification nor an incident-response or compliance system.

Unlike a new identity provider or payroll report, AccessReview works from five explicit CSV snapshots to expose exceptions for human assessment. It complements, not replaces, authoritative IGA, IAM, HRIS and access control processes.

## 1. Choose a workflow

**Laptop or phone, browser-only:** open [browser.html](browser.html) in a browser that allows local HTML scripts and Web Crypto, or serve that standalone file over HTTPS as a static web page. Select all five CSVs or tap **Load fictional demo**, review cards and download audit JSON. No installation, backend, API keys or network calls in the page; responsive card layout switches to a single column on narrow displays. Some phone file viewers do not execute downloaded HTML; use a normal browser with an authorized HTTPS static deployment instead. The docs/index.html copy is ready for free GitHub Pages hosting; enable Pages to make it available over HTTPS on a phone. Reviews are session-memory only, with no persistence after refresh/close: export before leaving. Reimporting the exact run preserves session reviews; different runs require confirmation. The standalone browser engine tracks revisions and exports JSON, but the Python version below is the persistent, multi-run audit option.

**Laptop, persistent SQLite + loopback dashboard:**

Python 3.10 or later; no third-party runtime dependencies, API keys, paid services or network access required.

```bash
python -m accessreview --db review.sqlite ingest examples --as-of 2026-12-30
python -m accessreview --db review.sqlite list --status pending
python -m accessreview --db review.sqlite serve
```

Open **http://127.0.0.1:8765** for the reviewer queue. The server is explicitly loopback-only. Review the finding, choose a decision and enter your pseudonymous reviewer ID and a reason. Download the requests and audit JSON. The browser interface calls the same guarded decision functions as the CLI.

```bash
# Replace FINDING_ID with the exact ID from list; confirm the revision before approval.
python -m accessreview --db review.sqlite decide FINDING_ID --revision 0 --reviewer REV01 --decision approve --reason "Reviewed authoritative HR and account evidence"
python -m accessreview --db review.sqlite export --out export.json
```

Use a new output path when exporting; existing files are never overwritten. To reproduce the shipped fictional scenario safely:

```bash
python scripts/demo.py ingest
python scripts/demo.py queue
python scripts/demo.py approve
python scripts/demo.py stale
python scripts/demo.py export
python scripts/demo.py inspect
```

This is deliberately synthetic. Never approve a real request merely because it resembles this example. The tool does not perform any account changes.

## 2. Inputs

Provide a private folder of five UTF-8 comma-delimited CSV files with **exact headers**. Use short, pseudonymous identifiers; no names, emails, credentials or access tokens. The exported data and local SQLite store remain sensitive even with pseudonyms.

| File | Exact fields |
|---|---|
| employees.csv | employee_id,status,role,previous_role,effective_date |
| accounts.csv | account_id,employee_id,system,enabled |
| grants.csv | account_id,entitlement,granted_date |
| policy.csv | role,system,entitlement,required |
| exceptions.csv | employee_id,system,entitlement,approved_by,starts,expires |

- Employee state must be active, terminated or leave. The previous role is optional for identifying residual grants after transfers. Dates use YYYY-MM-DD and employee/grant effective dates must not be future relative to the selected snapshot date.
- Accounts and policy use yes/no. Unmapped accounts may have a blank employee ID. Accounts declared disabled are not active and do not satisfy active required grants. Account IDs must be globally unique across input systems; qualify them upstream if needed.
- The policy must enumerate roles with allowed rights and identify which are mandatory. An unknown role is a hold for policy investigation, not blanket removal.
- Exceptions are employee/system/entitlement-specific, valid from starts through expires inclusive, with an identified approver. They do not bypass terminated-employment findings.
- Reject duplicate keys, malformed data, incorrect headers, future effective rows and impossible dates. Max 8 MiB and 50,000 rows per file, 10,000 findings per run; use independently complete scoped snapshots if data is larger.

## 3. How decisions work

| Finding group | Recommendation |
|---|---|
| Terminated + enabled account | Request disable (explicit human approval) |
| Residual transfer, excess grant, expired exception | Request revoke (explicit human approval) |
| Orphan account, unmapped grant or exception | Investigate identity/records; no automatic removal |
| Leave, unknown role, missing required grant | Review policy/need; no automatic removal or provisioning |

No inactive-account token/session verification is attempted. The input can be wrong or incomplete, so the review queue is advisory. Current snapshots are not historical reconstructions.

Every run binds SHA-256 of all five exact source files plus effective date and rule version. Reimport of identical input preserves decisions; changed source or date creates a new run with no inherited approval. Each review requires the exact current revision, reviewer ID and reason; stale concurrent updates fail, and the audit event remains. A later waive/defer supersedes a former approval, but the audit preserves it. Only latest approvals for disable/revoke proposals appear in the export; a JSON request is not an executable plan, and independent system-owner approval is still necessary.

The application is single-operator local, not a multi-user authentication system. Reviewer IDs are self-entered labels, not cryptographic identities; audit records are not a tamper-evident ledger. Server enforces same-origin POST, per-process CSRF token, strict loopback Host, bounded form size and escaped HTML. Do not port-forward, deploy publicly, use on a shared machine, or store secrets in the database. No external connector calls.

## 4. Fictional demonstration results

| Input / output | Verified |
|---|---:|
| Employee snapshots | 8 |
| Account snapshots | 11 |
| Access grants | 15 |
| Role entitlement policy rows | 4 |
| Exceptions | 3 |
| Findings | 10 |
| Critical / High / Medium | 1 / 6 / 3 |
| Active exceptions recognized | 1 |
| Approved request in demo | 1 |
| Real executed account changes | 0 |

The one critical finding is an enabled account for a terminated employee. A former sales grant is also present for a transfer into Finance; an expired payroll-export exception is flagged, but a current ERP admin exception is honored. Disabled accounts and unknown policy roles are not blindly removed. The fictional run shows one request approved, one stale duplicate decision rejected, and the advisory export inspected.

## 5. Test it

```bash
python -m unittest discover -s tests -v
```

31 automated tests cover exact finding counts, as-of rules, exception boundaries, policy ambiguity, malformed/duplicate inputs, idempotency, run separation, stale revisions, audit history, concurrent review, export refusal and an actual local HTTP and CLI process. A separate Node test (`node tests/test_browser.mjs`) verifies exact browser/Python engine parity and functional decisions, validation and export. Set PYTHON to your Python executable as needed; Node is a verification-only dependency. Responsive CSS/offline markup tested statically; the browser executable was unavailable, so no real phone viewport or browser visual test is claimed. A GitHub Actions cross-platform test matrix is included; hosted results are only verified after actual execution.

```text
CSV snapshots -> strict validation -> deterministic reconciliation
                                      |
                           SQLite review queue + audit
                                      |
                        explicit approval -> JSON request
                                      |
                   human system-owner process (outside this tool)
```

Optional demo regeneration: Linux PTY, Pillow, NumPy, FFmpeg with Flite and DejaVu fonts required, separate from the application. `python scripts/capture_demo.py` records real CLI events and replaces local demo assets.

MIT-licensed original, self-initiated AI-assisted implementation and verified demo. No production IAM deployment, real employee records, external adoption, or claim of unaided authorship.
