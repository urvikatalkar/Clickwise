# Rosé HR — Employee Payroll Management System

Java Swing desktop app + MySQL (JDBC) for a college DBMS project. Employee CRUD, payroll processing,
payroll history and printable / PDF payslips, with a warm cream-and-rose HR dashboard UI.

**Why Swing, not JavaFX:** JavaFX is no longer bundled with the JDK (11+) and needs extra SDK setup in most
labs. Swing ships with every JDK, so the project runs on a plain Java 8+ install. The code is Java 8 syntax.

---------------------------------------------------------------------------------------------------

## 1. Requirements
| Need | Notes |
|---|---|
| JDK 8 or newer | `javac -version` must work (a JRE alone cannot compile) |
| MySQL 8.x (5.7 works, but CHECK constraints are then ignored) | MariaDB 10.x also works |
| MySQL Connector/J jar | download from dev.mysql.com/downloads/connector/j (Platform Independent) and copy the `.jar` into `lib/` |

## 2. Create and populate the database
Choose **one**:

**A. Automatic (easiest).** Set your credentials (step 3) and start the app. If the `rose_hr` database does not
exist, a "First-time setup" dialog offers to create the tables and load the demo data.

**B. MySQL command line**
```bash
mysql -u root -p < database/schema.sql
mysql -u root -p < database/sample_data.sql
```
**C. MySQL Workbench:** File → Open SQL Script → run `database/schema.sql`, then `database/sample_data.sql`.

> `schema.sql` drops and recreates the tables — re-running it resets all data.

## 3. JDBC configuration
Edit **`db.properties`** (next to this README):
```
db.host=localhost
db.port=3306
db.name=rose_hr
db.user=root
db.password=your_password
```
Environment variables `ROSEHR_DB_HOST / PORT / NAME / USER / PASSWORD` override the file. Connection URL used:
`jdbc:mysql://host:port/rose_hr?useSSL=false&allowPublicKeyRetrieval=true&characterEncoding=UTF-8`.
If the connection fails the app shows the reason (wrong password, server down, DB missing) with a Retry button.

## 4. Build and run
```bash
./build.sh && ./run.sh        # Linux / macOS
build.bat   &&  run.bat       # Windows
```
Or with Maven: `mvn compile exec:java -Dexec.mainClass=com.rosehr.Main` (pom.xml provided).
IDE (NetBeans / Eclipse / IntelliJ): add `src/main/java` as source root, add the Connector/J jar to the classpath,
make sure the `database/*.sql` files are on the classpath under `/sql/` (only needed for option A), run `com.rosehr.Main`.

---------------------------------------------------------------------------------------------------

## 5. What is in the app
| # | Page | DBMS operation |
|---|---|---|
| 1 | Dashboard — totals, month payroll, pending payroll, 6-month expenditure chart, department donut, recent additions / payroll | aggregate queries (`COUNT`, `SUM`, `GROUP BY`, `NOT EXISTS`) |
| 2 | Employee Directory — search, department/status filters, column sorting, page size, View/Edit/Delete | READ (`LIKE`, `ORDER BY` whitelist, `LIMIT/OFFSET`) |
| 3 | Add Employee | CREATE (validated, unique ID + email) |
| 4 | Employee Profile — compensation summary, last 6 payrolls | READ details (joins) |
| 5 | Edit Employee (pre-filled) | UPDATE |
| 6 | Process Payroll — live breakdown, duplicate-period guard, confirmation | CREATE in a **transaction** (payroll + deduction lines) |
| 7 | Payroll History — month/year/employee/status filters, Mark Paid | READ via view `v_payroll_details`, UPDATE (payment status) |
| 8 | Payslip — from the saved record; Print; PDF export | READ (1 payroll + its deduction lines) |
| 9 | Delete confirmation | DELETE if no payroll, otherwise safe deactivation |
| 10 | Departments & Settings — department CRUD, payroll rules, org name / currency / accent | CRUD + `app_settings` |

### Schema (3NF)
```
departments 1───* employees 1───* payroll 1───* payroll_deductions        app_settings (key/value)
```
* `employees.emp_id` PK, `UNIQUE(email)`, FK → departments `ON DELETE RESTRICT`.
* `payroll`: `UNIQUE(emp_id, pay_year, pay_month)` blocks duplicate periods; FK → employees `ON DELETE RESTRICT`
  (payroll history can never be orphaned); `CHECK gross = basic + allowances + other_earnings` and
  `CHECK net = gross - total_deductions`; all money columns are `DECIMAL(12,2)`.
* **History is a snapshot:** each payroll row stores its own basic/allowances/other/gross/deductions/net and
  its own deduction lines, so editing an employee's current salary never changes past payslips.
* `payroll_deductions` is `ON DELETE CASCADE` (lines belong to their payroll record).
* Indexes on department, status, name, pay period and payment status; view `v_payroll_details` joins payroll ⨝ employees ⨝ departments.
* Every statement is a `PreparedStatement`; sort columns come from a whitelist; multi-step writes use
  `setAutoCommit(false)` / `commit` / `rollback`.

### Payroll rules (demo, editable in Settings)
```
Gross = Basic + Allowances + Other Earnings
Net   = Gross − Total Deductions
Deductions = PF (12% of basic) + Professional Tax (flat 200) + Demo Income Tax (5% of gross if gross > 50,000) + extra fixed deductions
```
These are illustrative demo rules, **not** tax, legal or statutory compliance advice.

### Delete behaviour
* No payroll history → permanent delete (inside a transaction).
* Has payroll history → deletion is refused; the dialog explains why and offers **Mark as Inactive** instead
  (record + payslips are kept; Inactive employees are excluded from payroll runs).

---------------------------------------------------------------------------------------------------

## 6. Demo sequence (≈5 minutes)
1. **Dashboard** — point out DB-derived cards, chart, "Demo data loaded" chip; change the month selector.
2. **Employees** — search "eng", filter *Engineering*, click the *Joined* header to sort, change rows to 25.
3. **Add Employee** — submit empty (inline errors), then add a real employee → lands on the new **Profile**.
4. **Edit Employee** — change designation/salary → Save → profile and directory show it.
5. **Process Payroll** — pick the new employee, watch the breakdown update, change *Other deductions*, Confirm → payslip opens.
6. Try processing **the same month again** → warning banner, button disabled (UNIQUE key also protects the DB).
7. **Payslip** — Export PDF, Print preview. Back to **Payroll History** — filter by employee, *Mark Paid* a pending row.
8. **Edit that employee's salary**, reopen the old payslip → unchanged (snapshot design).
9. **Delete** an employee with payroll → restriction dialog → *Mark as Inactive*; delete one without payroll (e.g. demo employee RH-1016) → permitted.
10. **Settings** — change PF % → run a new payroll; add/rename a department. Close and reopen the app → everything persisted.

## 7. Screenshot checklist (screenshots/ folder has a reference set in `docs/screenshots/`)
- [ ] Dashboard (cards, chart, donut, recent lists)  - [ ] Employee directory (filters + sort arrow)
- [ ] Add Employee (empty form with validation errors)  - [ ] Add Employee (filled) + success toast
- [ ] Employee profile  - [ ] Edit Employee (pre-filled)  - [ ] Updated directory row
- [ ] Process Payroll (breakdown)  - [ ] Confirm dialog  - [ ] Duplicate-period warning
- [ ] Payroll history (filtered)  - [ ] Payslip  - [ ] Exported PDF
- [ ] Delete restricted dialog  - [ ] Delete confirmation (employee without payroll)
- [ ] Departments & Settings  - [ ] MySQL: `SELECT * FROM payroll` and `SHOW CREATE TABLE payroll` (constraints)
- [ ] ER diagram / relational schema (from your DBMS submission)

## 8. Project layout
```
database/            schema.sql, sample_data.sql
src/main/java/com/rosehr/
  Main.java          entry point + first-run setup
  config/            AppConfig (db.properties / env)
  db/                Database (connections, friendly SQL errors), SchemaInitializer
  model/             Employee, Department, Payroll, DeductionItem, DashboardStats
  dao/               Employee/Department/Payroll/Stats/Settings DAOs (all SQL lives here)
  service/           PayrollCalculator, PayrollRules, PayrollService, Validators, Fmt, PayslipPdf
  ui/                MainFrame + 9 pages + widgets (cards, buttons, charts, dialogs, toasts)
  tools/             SmokeTest (console workflow test), ScreenshotTool (dev helper)
```

## 9. Testing
`com.rosehr.tools.SmokeTest` runs the database workflow without the GUI (add → edit → duplicate email → payroll maths →
duplicate payroll → history snapshot → delete restriction → deactivate → stats). It writes test rows (RH-9999) — use a
demo database.
`java -cp "build/classes:lib/*" com.rosehr.tools.SmokeTest`

## 10. Known limits
* Dates are typed as `YYYY-MM-DD` (no calendar popup).
* Accent colour changes apply on the next launch.
* Printing uses the Java print dialog; the PDF uses standard fonts, so the rupee sign prints as "Rs.".
* No login screen — the "HR Admin" avatar is decorative.
