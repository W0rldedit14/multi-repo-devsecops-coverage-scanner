# Multi-Repo DevSecOps Coverage Scanner 🔐

Enterprise-scale security compliance scanning that enforces DevSecOps standards across hundreds of repositories without relying on manual awareness or ad-hoc compliance checking.

## 🎯 Why This Matters

**The Problem:** Organizations with 100+ repos face a fundamental challenge—you can't scale governance through awareness campaigns or manual audits. You need automation that:
- Discovers security gaps automatically across all repos
- Reports findings in business language (compliance %, risk trends)
- Provides objective, policy-driven scoring
- Generates audit trails for compliance

**The Solution:** This tool treats security compliance as *infrastructure*—codified policies that are automatically enforced across your entire organization.

## 🏗 Architecture

```
┌─────────────────────────────────────────────────────────┐
│            Multi-Repo DevSecOps Scaler                  │
├─────────────────────────────────────────────────────────┤
│                                                           │
│  STEP 1: DISCOVERY (RepoScanner)                         │
│  ├─ Fetch all repos from org via GitHub API             │
│  ├─ Pagination support (100 repos/request)              │
│  └─ Parallel processing via batch scanning               │
│                                                           │
│  STEP 2: AUDIT (RepoScanner checks)                      │
│  ├─ ✅ Pipeline exists (.github/workflows)              │
│  ├─ ✅ Security jobs present (SAST, SCA, etc.)          │
│  ├─ ✅ Uses approved templates                           │
│  └─ ✅ Branch protection enabled                         │
│                                                           │
│  STEP 3: EVALUATION (ComplianceEngine)                   │
│  ├─ Score each repo: 0-100% (4 checks × 25 pts)         │
│  ├─ Classify risk: CRITICAL/HIGH/MEDIUM/LOW             │
│  └─ Identify specific gaps for each repo                │
│                                                           │
│  STEP 4: REPORTING (ReportGenerator)                     │
│  ├─ CSV: Detailed audit log for compliance teams        │
│  ├─ Metrics: Executive dashboard & risk breakdown       │
│  └─ Trends: Risk distribution & recommendations         │
│                                                           │
└─────────────────────────────────────────────────────────┘
```

## 📋 What It Checks

### ✅ 1. Pipeline Existence (25 points)
Verifies that repositories have a CI/CD pipeline defined.

```
Check: Does .github/workflows/ directory exist?
Policy: pipeline.required = true
Result: PASS if workflows detected, FAIL if missing
```

**Example:**
```
✅ api-service: Found 3 workflows
❌ legacy-monolith: No .github/workflows directory
```

### ✅ 2. Security Jobs (25 points)
Scans workflow files for security-related job definitions.

```
Check: Do workflows contain security job names?
Keywords: sast, sca, secret, dast, codeql, semgrep, snyk, gitleaks, trivy, etc.
Result: PASS if any security keyword found in job names
```

**Example:**
```
✅ payment-service: Found jobs:
   - sast-semgrep (matches 'sast')
   - secret-scan-gitleaks (matches 'secret')
   - sca-snyk (matches 'sca')

❌ web-frontend: Jobs found but none are security-related:
   - build
   - test
   - deploy
```

### ✅ 3. Approved Templates (25 points)
Ensures repos use standardized, policy-approved pipeline templates.

```
Check: Do workflows match approved template names?
Policy: approved_templates = ['devsecops.yml', 'security-pipeline.yml']
Result: PASS if workflow filename matches approved list
```

**Example:**
```
✅ api-service: Uses devsecops.yml (ACTIVE)
❌ data-pipeline: Uses custom-ci.yml (NOT IN APPROVED LIST)
```

### ✅ 4. Branch Protection (25 points)
Verifies default branch has protection rules enabled with strict status checks.

```
Check: Is default branch protected with strict mode?
Policy: branch_protection.required_status_checks.strict = true
Result: PASS if strict mode enabled, FAIL if missing
```

**Example:**
```
✅ api-service: main branch protected
   - Status checks: REQUIRED
   - Strict mode: ENABLED (up-to-date required)
   - Code owner review: REQUIRED
   
❌ web-frontend: main branch NOT protected
   - Direct pushes allowed
   - No status checks required
```

## 📊 Compliance Scoring

Each repository is scored out of 100 points (4 checks × 25 points each):

```
Pipeline          Security Jobs    Approved Template    Branch Protection
✅ 25 pts      +   ✅ 25 pts    +   ✅ 25 pts        +   ✅ 25 pts      = 100% COMPLIANT
❌ 0 pts       +   ✅ 25 pts    +   ❌ 0 pts         +   ❌ 0 pts        = 25% (HIGH RISK)
✅ 25 pts      +   ✅ 25 pts    +   ✅ 25 pts        +   ❌ 0 pts        = 75% (MEDIUM RISK)
```

### Risk Levels

| Score | Risk Level | Action |
|-------|-----------|--------|
| < 25% | 🚨 CRITICAL | Immediate action required (24-hour SLA) |
| 25-50% | 🔴 HIGH | Manual review required (72-hour SLA) |
| 50-75% | 🟡 MEDIUM | Address gaps (1-week SLA) |
| 75-100% | ✅ LOW | Healthy compliance posture |

## 📈 Output & Metrics

### CSV Report (`reports/compliance.csv`)

Detailed audit for compliance and security teams:

```csv
repo_name,compliance_score,risk_level,has_pipeline,has_security_jobs,uses_approved_template,branch_protected,issues
api-service,100.0,LOW,true,true,true,true,None
web-frontend,25.0,HIGH,true,false,false,false,Missing security scanning jobs (SAST, SCA, secrets) | Not using approved pipeline template | Default branch not protected with strict status checks
data-pipeline,75.0,MEDIUM,true,true,false,true,Not using approved pipeline template
payment-service,50.0,HIGH,true,false,true,false,Missing security scanning jobs (SAST, SCA, secrets) | Default branch not protected with strict status checks
legacy-monolith,0.0,CRITICAL,false,false,false,false,Missing CI/CD pipeline | Missing security scanning jobs (SAST, SCA, secrets) | Not using approved pipeline template | Default branch not protected with strict status checks
```

### Executive Metrics (`metrics/stats.md`)

Board-ready summary with trends and recommendations:

```markdown
# DevSecOps Compliance Metrics Report

## Executive Summary
- **Total Repositories Scanned:** 127
- **Fully Compliant (100%):** 95 (74.8%)
- **Average Compliance Score:** 82.3%
- **Risk Trend:** 🟡 MEDIUM - Address within 1 week

## Risk Distribution
| Risk Level | Count | Percentage |
|-----------|-------|-----------|
| 🚨 CRITICAL | 3 | 2.4% |
| 🔴 HIGH | 15 | 11.8% |
| 🟡 MEDIUM | 14 | 11.0% |
| ✅ LOW | 95 | 74.8% |

## Compliance Breakdown by Check
| Category | Compliant | Percentage |
|----------|-----------|-----------|
| Pipeline Exists | 124/127 | 97.6% |
| Security Jobs Present | 110/127 | 86.6% |
| Uses Approved Template | 108/127 | 85.0% |
| Branch Protected | 109/127 | 85.8% |
```

**Key Metrics:**
- Compliance % (board-level KPI)
- Coverage % per security category
- Risk distribution (CRITICAL/HIGH/MEDIUM/LOW)
- At-risk repos requiring attention

## 🚀 Installation

### Prerequisites
```bash
python >= 3.8
pip install requests pyyaml
```

### Setup

1. **Clone repository**
```bash
git clone https://github.com/YOUR_ORG/devsecops-multi-repo-scaler.git
cd devsecops-multi-repo-scaler
```

2. **Create configuration structure**
```bash
mkdir -p config policies reports metrics
```

3. **Add configuration files**

**config/repos.yaml:**
```yaml
organization: my-org
scan_settings:
  include_archived: false
  include_private: true
  batch_size: 20
```

**policies/required-pipeline.yml:**
```yaml
organization:
  name: "ACME Corp"
  security_team: "security@acme.com"

approved_templates:
  - name: "devsecops.yml"
    status: "ACTIVE"
  - name: "security-pipeline.yml"
    status: "ACTIVE"

security_jobs:
  sast:
    required: true
    minimum_tools: 1
  secret_scanning:
    required: true
    minimum_tools: 1
  sca:
    required: true
    minimum_tools: 1

branch_protection:
  default_branch_protected: true
  required_status_checks:
    strict: true

risk_thresholds:
  critical:
    score_below: 0.25
  high:
    score_below: 0.50
  medium:
    score_below: 0.75
```

4. **Authenticate**
```bash
export GITHUB_TOKEN=ghp_YOUR_TOKEN_HERE
# Required scopes: repo, read:org
```

## 📖 Usage

### Basic Scan
```bash
python main.py
```

**Output:**
```
======================================================================
DEVSECOPS COMPLIANCE SCAN SUMMARY
======================================================================
Organization: my-org
Scan Date: 2025-12-24 10:30:45
----------------------------------------------------------------------
Total Repositories: 127
Compliant (100%): 95 (74.8%)
Average Compliance: 82.3%
----------------------------------------------------------------------
Risk Distribution:
  🚨 CRITICAL: 3
  🔴 HIGH: 15
  🟡 MEDIUM: 14
  ✅ LOW: 95
======================================================================
📊 Reports generated:
   - reports/compliance.csv
   - metrics/stats.md
======================================================================
```

### Review Reports
```bash
# Detailed audit data
cat reports/compliance.csv

# Executive summary
cat metrics/stats.md
```

## 🔄 Integration Patterns

### GitHub Actions (Scheduled Weekly Scan)
```yaml
# .github/workflows/devsecops-scan.yml
name: DevSecOps Compliance Scan
on:
  schedule:
    - cron: '0 2 * * 0'  # Weekly Sunday 2am UTC

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.10'
      
      - name: Install dependencies
        run: pip install -r requirements.txt
      
      - name: Run compliance scan
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: python main.py
      
      - name: Upload reports
        uses: actions/upload-artifact@v3
        with:
          name: compliance-reports
          path: |
            reports/
            metrics/
          retention-days: 90
      
      - name: Commit reports to repo
        run: |
          git config user.name "DevSecOps Bot"
          git config user.email "devsecops@acme.com"
          git add reports/ metrics/
          git commit -m "chore: update compliance reports" || true
          git push || true
```

### Manual Scan via CLI
```bash
# Run locally to test before scheduling
./main.py

# Check results
ls -la reports/compliance.csv
cat metrics/stats.md
```

### Integration with Compliance Systems
```python
import csv
from pathlib import Path

# Read scan results
with open('reports/compliance.csv') as f:
    reader = csv.DictReader(f)
    for repo in reader:
        compliance_score = float(repo['compliance_score'])
        risk_level = repo['risk_level']
        
        # Send to Slack, PagerDuty, Jira, etc.
        if risk_level == 'CRITICAL':
            alert_security_team(repo['repo_name'], repo['issues'])
```

## 📁 Project Structure
```
devsecops-multi-repo-scaler/
├── main.py                          # Entry point & orchestrator
├── config/
│   └── repos.yaml                   # Organization & scan settings
├── policies/
│   └── required-pipeline.yml        # Security policies & standards
├── reports/
│   └── compliance.csv               # Detailed audit results
├── metrics/
│   └── stats.md                     # Executive summary
├── requirements.txt                 # Python dependencies
└── README.md                        # This file
```

## 🏆 Portfolio Value

**What This Demonstrates:**

1. **Enterprise Thinking** - Scales to 100s/1000s of repos automatically
2. **Policy-Driven Governance** - Security defined in YAML, enforced by code
3. **Objective Metrics** - Compliance %, not vanity metrics
4. **Real GitHub API** - Production-ready integration, error handling
5. **Operational Excellence** - Automated auditing, trend analysis

**Interview Talking Points:**

- *"This tool scans our org's repositories automatically to ensure compliance with security standards"*
- *"It provides objective compliance scoring (0-100%) across all repos without manual intervention"*
- *"Risk levels are classified automatically, helping teams prioritize remediation"*
- *"We generate weekly reports for compliance and security teams"*
- *"The policies are version-controlled in YAML, making standards transparent and auditable"*

## 🔧 Extending the Scaler

### Add Custom Security Checks
```python
def check_container_signing(self, repo: Dict) -> bool:
    """Check if container images are signed"""
    # Your logic here
    return has_signing
```

### Add New Report Formats
```python
def generate_json_report(audits: List[RepoAudit]):
    """Export to JSON for integration with other tools"""
    data = [asdict(a) for a in audits]
    with open('reports/compliance.json', 'w') as f:
        json.dump(data, f)
```

### Support Additional VCS Platforms
```python
class GitLabScanner(RepoScanner):
    """Extend to scan GitLab instances"""
    def __init__(self, gitlab_token, group_id):
        # GitLab API implementation
```

## 📝 Requirements

```
requests>=2.31.0
pyyaml>=6.0
```

## 📚 Related Documentation

See the included guides for detailed information:
- `devsecops.yml` - Example of approved pipeline template
- `required-pipeline.yml` - Complete policy document
- Policy enforcement guide - How validation actually works

## 🤝 Contributing

Contributions welcome! Focus areas:
- Additional security checks
- Support for GitLab/Gitea/Gitea
- Metrics export (Prometheus, Datadog)
- Custom report formats

## 📄 License

MIT

---

**Built for DevSecOps Engineers who scale organizations, not just codebases.**