#!/usr/bin/env python3
"""
Multi-Repo DevSecOps Scaler
Enforces security standards across hundreds of repositories
Focuses on: Scanning, Auditing, Reporting
"""

import os
import csv
import requests
from datetime import datetime
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict
import logging
import yaml

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class RepoAudit:
    """Audit result for a single repository"""
    repo_name: str
    org: str
    has_pipeline: bool
    has_security_jobs: bool
    uses_approved_template: bool
    branch_protected: bool
    compliance_score: float
    risk_level: str
    issues: List[str]


@dataclass
class ComplianceMetrics:
    """Organization-wide compliance metrics"""
    total_repos: int
    compliant_repos: int
    compliance_percent: float
    avg_compliance_score: float
    risk_distribution: Dict[str, int]
    scan_timestamp: str


class RepoScanner:
    """Scans repositories for security compliance"""
    
    def __init__(self, github_token: str, org: str):
        self.github_token = github_token
        self.org = org
        self.headers = {
            'Authorization': f'token {github_token}',
            'Accept': 'application/vnd.github.v3+json'
        }
        self.base_url = 'https://api.github.com'
    
    def get_repos(self) -> List[Dict]:
        """Fetch all repos from organization"""
        repos = []
        page = 1
        
        while True:
            url = f'{self.base_url}/orgs/{self.org}/repos'
            params = {'per_page': 100, 'page': page, 'type': 'all'}
            
            try:
                resp = requests.get(url, headers=self.headers, params=params, timeout=10)
                
                if resp.status_code != 200:
                    logger.error(f"Failed to fetch repos: {resp.status_code}")
                    break
                
                data = resp.json()
                if not data:
                    break
                
                repos.extend(data)
                page += 1
                
            except Exception as e:
                logger.error(f"Error fetching repos: {e}")
                break
        
        return repos
    
    def check_pipeline_exists(self, repo: Dict) -> bool:
        """Check if repo has CI/CD pipeline"""
        repo_name = repo['name']
        workflows_url = f"{self.base_url}/repos/{self.org}/{repo_name}/contents/.github/workflows"
        
        try:
            resp = requests.get(workflows_url, headers=self.headers, timeout=10)
            return resp.status_code == 200
        except Exception as e:
            logger.debug(f"Error checking pipeline for {repo_name}: {e}")
            return False
    
    def check_security_jobs(self, repo: Dict) -> bool:
        """Check for security-related jobs in workflows"""
        repo_name = repo['name']
        workflows_url = f"{self.base_url}/repos/{self.org}/{repo_name}/contents/.github/workflows"
        security_keywords = [
            'sast', 'dast', 'sca', 'secret', 'scan', 'security',
            'codeql', 'semgrep', 'snyk', 'gitleaks', 'trivy', 'dependabot'
        ]
        
        try:
            resp = requests.get(workflows_url, headers=self.headers, timeout=10)
            if resp.status_code != 200:
                return False
            
            workflows = resp.json()
            
            for workflow in workflows:
                if workflow['type'] == 'file' and workflow['name'].endswith('.yml'):
                    content_url = workflow['download_url']
                    workflow_resp = requests.get(content_url, timeout=10)
                    
                    try:
                        content = yaml.safe_load(workflow_resp.text)
                        if content and 'jobs' in content:
                            job_names = content['jobs'].keys()
                            
                            # Check if any job matches security keywords
                            for job_name in job_names:
                                if any(kw in job_name.lower() for kw in security_keywords):
                                    return True
                    except yaml.YAMLError:
                        logger.debug(f"Failed to parse workflow: {workflow['name']}")
                        continue
            
            return False
            
        except Exception as e:
            logger.debug(f"Error checking security jobs for {repo_name}: {e}")
            return False
    
    def check_approved_template(self, repo: Dict, approved_templates: List[str]) -> bool:
        """Check if repo uses approved pipeline template"""
        repo_name = repo['name']
        workflows_url = f"{self.base_url}/repos/{self.org}/{repo_name}/contents/.github/workflows"
        
        try:
            resp = requests.get(workflows_url, headers=self.headers, timeout=10)
            if resp.status_code != 200:
                return False
            
            workflows = resp.json()
            
            for workflow in workflows:
                if workflow['type'] == 'file':
                    for approved in approved_templates:
                        if approved in workflow['name']:
                            return True
            
            return False
            
        except Exception as e:
            logger.debug(f"Error checking template for {repo_name}: {e}")
            return False
    
    def check_branch_protection(self, repo: Dict) -> bool:
        """Check if default branch has protection enabled"""
        repo_name = repo['name']
        default_branch = repo.get('default_branch', 'main')
        protection_url = f"{self.base_url}/repos/{self.org}/{repo_name}/branches/{default_branch}/protection"
        
        try:
            resp = requests.get(protection_url, headers=self.headers, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                # Check for strict status checks
                status_checks = data.get('required_status_checks', {})
                return status_checks.get('strict', False)
            
            return False
            
        except Exception as e:
            logger.debug(f"Error checking branch protection for {repo_name}: {e}")
            return False


class ComplianceEngine:
    """Evaluates compliance against policies"""
    
    def __init__(self, policies: Dict):
        self.policies = policies
        self.risk_thresholds = policies.get('risk_thresholds', {})
    
    def evaluate(self, repo: Dict, audit_data: Dict) -> RepoAudit:
        """Calculate compliance score for a repo"""
        issues = []
        score_items = []
        
        # Check 1: Pipeline exists
        if not audit_data['has_pipeline']:
            issues.append("Missing CI/CD pipeline")
            score_items.append(0)
        else:
            score_items.append(1)
        
        # Check 2: Security jobs present
        if not audit_data['has_security_jobs']:
            issues.append("Missing security scanning jobs (SAST, SCA, secrets)")
            score_items.append(0)
        else:
            score_items.append(1)
        
        # Check 3: Approved template
        if not audit_data['uses_approved_template']:
            issues.append("Not using approved pipeline template")
            score_items.append(0)
        else:
            score_items.append(1)
        
        # Check 4: Branch protection
        if not audit_data['branch_protected']:
            issues.append("Default branch not protected with strict status checks")
            score_items.append(0)
        else:
            score_items.append(1)
        
        # Calculate compliance score (0-100)
        compliance_score = (sum(score_items) / len(score_items)) * 100 if score_items else 0
        
        # Determine risk level
        risk_level = self._classify_risk(compliance_score)
        
        return RepoAudit(
            repo_name=repo['name'],
            org=repo.get('organization', {}).get('login', 'unknown') if isinstance(repo.get('organization'), dict) else self.policies.get('organization', {}).get('name', 'unknown'),
            has_pipeline=audit_data['has_pipeline'],
            has_security_jobs=audit_data['has_security_jobs'],
            uses_approved_template=audit_data['uses_approved_template'],
            branch_protected=audit_data['branch_protected'],
            compliance_score=compliance_score,
            risk_level=risk_level,
            issues=issues
        )
    
    def _classify_risk(self, score: float) -> str:
        """Classify risk level based on compliance score"""
        thresholds = self.risk_thresholds
        
        if score < thresholds.get('critical', {}).get('score_below', 0.25) * 100:
            return 'CRITICAL'
        elif score < thresholds.get('high', {}).get('score_below', 0.50) * 100:
            return 'HIGH'
        elif score < thresholds.get('medium', {}).get('score_below', 0.75) * 100:
            return 'MEDIUM'
        else:
            return 'LOW'


class ReportGenerator:
    """Generates compliance reports"""
    
    @staticmethod
    def generate_csv_report(audits: List[RepoAudit], output_file: str = "reports/compliance.csv"):
        """Generate CSV compliance report"""
        os.makedirs(os.path.dirname(output_file) or '.', exist_ok=True)
        
        with open(output_file, 'w', newline='') as f:
            fieldnames = [
                'repo_name', 'compliance_score', 'risk_level',
                'has_pipeline', 'has_security_jobs',
                'uses_approved_template', 'branch_protected', 'issues'
            ]
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for audit in audits:
                row = asdict(audit)
                row['issues'] = ' | '.join(audit.issues) if audit.issues else 'None'
                # Remove 'org' from output
                del row['org']
                writer.writerow(row)
        
        logger.info(f"CSV report saved to {output_file}")
    
    @staticmethod
    def generate_metrics_report(audits: List[RepoAudit], output_file: str = "metrics/stats.md"):
        """Generate executive metrics report"""
        os.makedirs(os.path.dirname(output_file) or '.', exist_ok=True)
        
        total = len(audits)
        compliant = sum(1 for a in audits if a.compliance_score == 100)
        avg_score = sum(a.compliance_score for a in audits) / total if total > 0 else 0
        
        # Risk distribution
        risk_counts = {
            'CRITICAL': sum(1 for a in audits if a.risk_level == 'CRITICAL'),
            'HIGH': sum(1 for a in audits if a.risk_level == 'HIGH'),
            'MEDIUM': sum(1 for a in audits if a.risk_level == 'MEDIUM'),
            'LOW': sum(1 for a in audits if a.risk_level == 'LOW'),
        }
        
        # Coverage by check
        pipeline_count = sum(1 for a in audits if a.has_pipeline)
        security_jobs_count = sum(1 for a in audits if a.has_security_jobs)
        template_count = sum(1 for a in audits if a.uses_approved_template)
        protection_count = sum(1 for a in audits if a.branch_protected)
        
        # Risk trend indicator
        if risk_counts['CRITICAL'] > total * 0.2:
            risk_trend = "🚨 CRITICAL - Immediate action required"
        elif risk_counts['HIGH'] > total * 0.3:
            risk_trend = "🔴 HIGH - Address within 72 hours"
        elif risk_counts['MEDIUM'] > total * 0.4:
            risk_trend = "🟡 MEDIUM - Address within 1 week"
        else:
            risk_trend = "✅ LOW - Healthy compliance posture"
        
        metrics = ComplianceMetrics(
            total_repos=total,
            compliant_repos=compliant,
            compliance_percent=(compliant / total * 100) if total > 0 else 0,
            avg_compliance_score=avg_score,
            risk_distribution=risk_counts,
            scan_timestamp=datetime.now().isoformat()
        )
        
        content = f"""# DevSecOps Compliance Metrics Report
**Scan Date:** {metrics.scan_timestamp}

## Executive Summary
- **Total Repositories Scanned:** {metrics.total_repos}
- **Fully Compliant (100%):** {metrics.compliant_repos} ({metrics.compliance_percent:.1f}%)
- **Average Compliance Score:** {metrics.avg_compliance_score:.1f}%
- **Risk Trend:** {risk_trend}

## Risk Distribution
| Risk Level | Count | Percentage |
|-----------|-------|-----------|
| 🚨 CRITICAL | {risk_counts['CRITICAL']} | {(risk_counts['CRITICAL']/total*100):.1f}% |
| 🔴 HIGH | {risk_counts['HIGH']} | {(risk_counts['HIGH']/total*100):.1f}% |
| 🟡 MEDIUM | {risk_counts['MEDIUM']} | {(risk_counts['MEDIUM']/total*100):.1f}% |
| ✅ LOW | {risk_counts['LOW']} | {(risk_counts['LOW']/total*100):.1f}% |

## Compliance Breakdown by Check
| Category | Compliant | Percentage |
|----------|-----------|-----------|
| Pipeline Exists | {pipeline_count}/{total} | {(pipeline_count/total*100):.1f}% |
| Security Jobs Present | {security_jobs_count}/{total} | {(security_jobs_count/total*100):.1f}% |
| Uses Approved Template | {template_count}/{total} | {(template_count/total*100):.1f}% |
| Branch Protected | {protection_count}/{total} | {(protection_count/total*100):.1f}% |

## Repositories by Risk Level

### 🚨 CRITICAL (Immediate Action Required)
"""
        critical_repos = sorted([a for a in audits if a.risk_level == 'CRITICAL'], 
                               key=lambda x: x.compliance_score)
        if critical_repos:
            for repo in critical_repos[:10]:  # Show top 10
                content += f"- **{repo.repo_name}** ({repo.compliance_score:.0f}%) - {', '.join(repo.issues[:2])}\n"
        else:
            content += "- No critical repositories\n"
        
        content += "\n### 🔴 HIGH (72-hour SLA)\n"
        high_repos = sorted([a for a in audits if a.risk_level == 'HIGH'], 
                           key=lambda x: x.compliance_score)
        if high_repos:
            for repo in high_repos[:10]:
                content += f"- **{repo.repo_name}** ({repo.compliance_score:.0f}%)\n"
        else:
            content += "- No high-risk repositories\n"
        
        content += "\n## Recommendations\n"
        content += "1. **Priority:** Address CRITICAL repositories within 24 hours\n"
        content += "2. **Action:** Review compliance report and implement required fixes\n"
        content += "3. **Monitoring:** Weekly scans to track compliance improvement\n"
        
        with open(output_file, 'w') as f:
            f.write(content)
        
        logger.info(f"Metrics report saved to {output_file}")
        
        return metrics


class DevSecOpsScaler:
    """Main orchestrator for multi-repo scanning"""
    
    def __init__(self, config_file: str = "config/repos.yaml", 
                 policies_file: str = "policies/required-pipeline.yml"):
        self.config = self._load_yaml(config_file)
        self.policies = self._load_yaml(policies_file)
        
        github_token = os.getenv('GITHUB_TOKEN')
        if not github_token:
            raise ValueError("GITHUB_TOKEN environment variable required")
        
        self.org = self.config.get('organization', 'my-org')
        self.scanner = RepoScanner(github_token, self.org)
        self.engine = ComplianceEngine(self.policies)
    
    @staticmethod
    def _load_yaml(file_path: str) -> Dict:
        """Load YAML configuration file"""
        try:
            with open(file_path, 'r') as f:
                return yaml.safe_load(f) or {}
        except FileNotFoundError:
            logger.error(f"Config file not found: {file_path}")
            return {}
        except yaml.YAMLError as e:
            logger.error(f"Error parsing YAML: {e}")
            return {}
    
    def scan(self) -> List[RepoAudit]:
        """Execute full compliance scan across all repos"""
        logger.info(f"Starting DevSecOps compliance scan for org: {self.org}")
        
        repos = self.scanner.get_repos()
        logger.info(f"Found {len(repos)} repositories to scan")
        
        if not repos:
            logger.warning("No repositories found")
            return []
        
        audits = []
        approved_templates = [t['name'] for t in self.policies.get('approved_templates', [])]
        
        for i, repo in enumerate(repos, 1):
            repo_name = repo['name']
            logger.info(f"[{i}/{len(repos)}] Scanning {repo_name}...")
            
            # Run all checks
            has_pipeline = self.scanner.check_pipeline_exists(repo)
            has_security_jobs = self.scanner.check_security_jobs(repo)
            uses_template = self.scanner.check_approved_template(repo, approved_templates)
            branch_protected = self.scanner.check_branch_protection(repo)
            
            # Evaluate compliance
            audit = self.engine.evaluate(repo, {
                'has_pipeline': has_pipeline,
                'has_security_jobs': has_security_jobs,
                'uses_approved_template': uses_template,
                'branch_protected': branch_protected
            })
            
            audits.append(audit)
        
        logger.info(f"Scan complete. {len(audits)} repositories evaluated.")
        return audits
    
    def generate_reports(self, audits: List[RepoAudit]):
        """Generate all compliance reports"""
        if not audits:
            logger.warning("No audits to report on")
            return
        
        ReportGenerator.generate_csv_report(audits)
        metrics = ReportGenerator.generate_metrics_report(audits)
        
        # Print summary to console
        print("\n" + "=" * 70)
        print("DEVSECOPS COMPLIANCE SCAN SUMMARY".center(70))
        print("=" * 70)
        print(f"Organization: {self.org}")
        print(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("-" * 70)
        print(f"Total Repositories: {metrics.total_repos}")
        print(f"Compliant (100%): {metrics.compliant_repos} ({metrics.compliance_percent:.1f}%)")
        print(f"Average Compliance: {metrics.avg_compliance_score:.1f}%")
        print("-" * 70)
        print("Risk Distribution:")
        print(f"  🚨 CRITICAL: {metrics.risk_distribution['CRITICAL']}")
        print(f"  🔴 HIGH: {metrics.risk_distribution['HIGH']}")
        print(f"  🟡 MEDIUM: {metrics.risk_distribution['MEDIUM']}")
        print(f"  ✅ LOW: {metrics.risk_distribution['LOW']}")
        print("=" * 70)
        print(f"📊 Reports generated:")
        print(f"   - reports/compliance.csv")
        print(f"   - metrics/stats.md")
        print("=" * 70 + "\n")


def main():
    """Entry point"""
    try:
        scaler = DevSecOpsScaler()
        audits = scaler.scan()
        scaler.generate_reports(audits)
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        return 1
    
    return 0


if __name__ == '__main__':
    exit(main())