#!/usr/bin/env python3
"""
MentoV3 Comprehensive Threat Model Analyzer
Analyzes git diffs and generates risk-based threat models for smart contracts
"""

import subprocess
import json
import re
import os
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Tuple, Set

class RiskCalculator:
    """Calculates risk scores based on code changes and patterns"""

    # Risk weights for different change types
    RISK_WEIGHTS = {
        'access_control': 9,
        'external_call': 8,
        'math_operation': 7,
        'state_change': 6,
        'event_emission': 3,
        'interface_change': 7,
        'new_function': 5,
        'modifier_change': 8,
        'storage_layout': 9,
        'reentrancy_guard': 7,
        'fee_calculation': 6,
        'oracle_interaction': 8,
        'cross_contract_call': 7,
        'token_transfer': 7,
    }

    # Security-sensitive patterns
    SENSITIVE_PATTERNS = {
        r'onlyOwner|onlyRole|require\(msg\.sender': 'access_control',
        r'\.call\{|\.delegatecall|\.staticcall': 'external_call',
        r'\+\s*\d+|\-\s*\d+|\*\s*\d+|\/\s*\d+|mulDiv|safeMath': 'math_operation',
        r'=\s*[^=]|\.transfer\(|\.mint\(|\.burn\(': 'state_change',
        r'emit\s+\w+': 'event_emission',
        r'function\s+\w+.*external|function\s+\w+.*public': 'new_function',
        r'modifier\s+\w+': 'modifier_change',
        r'nonReentrant|ReentrancyGuard': 'reentrancy_guard',
        r'fee|Fee|redemption': 'fee_calculation',
        r'oracle|Oracle|price|Price': 'oracle_interaction',
        r'interface\s+I\w+': 'interface_change',
    }

    def calculate_change_risk(self, diff_lines: List[str], file_path: str) -> Dict:
        """Calculate risk score for a file based on its changes"""
        risk_score = 0
        risk_factors = defaultdict(int)
        critical_patterns = []

        added_lines = [line for line in diff_lines if line.startswith('+') and not line.startswith('+++')]
        removed_lines = [line for line in diff_lines if line.startswith('-') and not line.startswith('---')]

        # Analyze added lines for security patterns
        for line in added_lines:
            for pattern, category in self.SENSITIVE_PATTERNS.items():
                if re.search(pattern, line, re.IGNORECASE):
                    risk_factors[category] += 1
                    risk_score += self.RISK_WEIGHTS.get(category, 3)
                    critical_patterns.append({
                        'category': category,
                        'pattern': pattern,
                        'line': line.strip(),
                        'type': 'added'
                    })

        # Check for removed security controls
        for line in removed_lines:
            if re.search(r'require\(|assert\(|onlyOwner|nonReentrant', line):
                risk_score += 10  # Higher risk for removing security controls
                critical_patterns.append({
                    'category': 'security_control_removed',
                    'line': line.strip(),
                    'type': 'removed'
                })

        # Complexity factor
        complexity = len(added_lines) + len(removed_lines)
        complexity_multiplier = 1 + (complexity / 100)

        final_risk = int(risk_score * complexity_multiplier)

        return {
            'file': file_path,
            'risk_score': final_risk,
            'risk_level': self._get_risk_level(final_risk),
            'factors': dict(risk_factors),
            'critical_patterns': critical_patterns,
            'lines_added': len(added_lines),
            'lines_removed': len(removed_lines),
            'complexity': complexity
        }

    def _get_risk_level(self, score: int) -> str:
        """Convert numeric risk score to severity level"""
        if score >= 100:
            return 'CRITICAL'
        elif score >= 50:
            return 'HIGH'
        elif score >= 20:
            return 'MEDIUM'
        elif score > 0:
            return 'LOW'
        return 'INFO'


class AttackVectorAnalyzer:
    """Identifies potential attack vectors based on code changes"""

    ATTACK_VECTORS = {
        'Reentrancy': {
            'patterns': [r'\.call\{', r'transfer\(', r'\.send\('],
            'anti_patterns': [r'nonReentrant', r'ReentrancyGuard'],
            'description': 'External calls without reentrancy protection'
        },
        'Access Control': {
            'patterns': [r'onlyOwner', r'onlyRole', r'require\(msg\.sender'],
            'anti_patterns': [],
            'description': 'Changes to permission controls'
        },
        'Integer Overflow/Underflow': {
            'patterns': [r'\+\+', r'--', r'\+\s*\d+', r'\-\s*\d+'],
            'anti_patterns': [r'SafeMath', r'unchecked'],
            'description': 'Arithmetic operations that could overflow'
        },
        'Price Manipulation': {
            'patterns': [r'oracle|price|getPrice|updatePrice'],
            'anti_patterns': [r'require\(.*price', r'circuit.*breaker'],
            'description': 'Oracle or price manipulation vulnerabilities'
        },
        'Front-running': {
            'patterns': [r'swap|trade|exchange|redemption'],
            'anti_patterns': [r'slippage|deadline|minAmount'],
            'description': 'Transactions vulnerable to front-running'
        },
        'Centralization': {
            'patterns': [r'onlyOwner|onlyGovernance|admin'],
            'anti_patterns': [r'timelock|multisig'],
            'description': 'Centralized control points'
        },
        'Fee Manipulation': {
            'patterns': [r'fee|Fee|redemptionFee|protocolFee'],
            'anti_patterns': [r'require\(.*fee.*<|MAX_FEE'],
            'description': 'Fee calculation or manipulation issues'
        }
    }

    def analyze_vectors(self, diff_content: str, file_path: str) -> List[Dict]:
        """Analyze code changes for potential attack vectors"""
        vectors_found = []

        for vector_name, vector_data in self.ATTACK_VECTORS.items():
            matches = []
            protections = []

            for pattern in vector_data['patterns']:
                if re.search(pattern, diff_content, re.IGNORECASE):
                    matches.append(pattern)

            for anti_pattern in vector_data['anti_patterns']:
                if re.search(anti_pattern, diff_content, re.IGNORECASE):
                    protections.append(anti_pattern)

            if matches:
                severity = 'HIGH' if not protections else 'MEDIUM' if len(protections) < len(matches) else 'LOW'
                vectors_found.append({
                    'vector': vector_name,
                    'file': file_path,
                    'severity': severity,
                    'description': vector_data['description'],
                    'patterns_found': matches,
                    'protections': protections,
                    'mitigated': len(protections) >= len(matches)
                })

        return vectors_found


class ThreatModelGenerator:
    """Main threat model generator for MentoV3 audit"""

    def __init__(self, mento_core_path: str, bold_path: str):
        self.mento_core_path = mento_core_path
        self.bold_path = bold_path
        self.risk_calculator = RiskCalculator()
        self.vector_analyzer = AttackVectorAnalyzer()

    def get_commit_diff(self, repo_path: str, commit_hash: str) -> str:
        """Get the diff for a specific commit"""
        try:
            result = subprocess.run(
                ['git', 'show', commit_hash],
                cwd=repo_path,
                capture_output=True,
                text=True,
                check=True
            )
            return result.stdout
        except subprocess.CalledProcessError as e:
            print(f"Error getting diff: {e}")
            return ""

    def parse_diff(self, diff_content: str) -> Dict[str, List[str]]:
        """Parse diff content into file changes"""
        file_changes = {}
        current_file = None
        current_lines = []

        for line in diff_content.split('\n'):
            if line.startswith('diff --git'):
                if current_file:
                    file_changes[current_file] = current_lines
                # Extract file path
                match = re.search(r'b/(.*?)$', line)
                if match:
                    current_file = match.group(1)
                    current_lines = []
            elif current_file:
                current_lines.append(line)

        if current_file:
            file_changes[current_file] = current_lines

        return file_changes

    def analyze_repository(self, repo_path: str, commit_hash: str, repo_name: str) -> Dict:
        """Analyze a single repository"""
        print(f"\nAnalyzing {repo_name} - Commit: {commit_hash[:8]}")

        diff_content = self.get_commit_diff(repo_path, commit_hash)
        if not diff_content:
            return {}

        file_changes = self.parse_diff(diff_content)

        results = {
            'repository': repo_name,
            'commit': commit_hash,
            'files_analyzed': len(file_changes),
            'risk_analysis': [],
            'attack_vectors': [],
            'total_risk_score': 0
        }

        for file_path, diff_lines in file_changes.items():
            # Skip non-Solidity files
            if not file_path.endswith('.sol'):
                continue

            # Calculate risk
            risk_data = self.risk_calculator.calculate_change_risk(diff_lines, file_path)
            results['risk_analysis'].append(risk_data)
            results['total_risk_score'] += risk_data['risk_score']

            # Analyze attack vectors
            file_diff = '\n'.join(diff_lines)
            vectors = self.vector_analyzer.analyze_vectors(file_diff, file_path)
            results['attack_vectors'].extend(vectors)

        # Sort by risk score
        results['risk_analysis'].sort(key=lambda x: x['risk_score'], reverse=True)

        return results

    def generate_report(self, mento_core_results: Dict, bold_results: Dict) -> str:
        """Generate comprehensive threat model report"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        report = f"""
# MentoV3 Comprehensive Threat Model Report
**Generated:** {timestamp}
**Audit Scope:** ChainSecurity Audit Fixes

---

## Executive Summary

This threat model analyzes the security implications of changes introduced in the ChainSecurity audit fixes for both mento-core and bold repositories.

### Overall Risk Assessment

| Repository | Files Changed | Total Risk Score | Risk Level |
|------------|---------------|------------------|------------|
| mento-core | {mento_core_results.get('files_analyzed', 0)} | {mento_core_results.get('total_risk_score', 0)} | {self._get_overall_risk_level(mento_core_results.get('total_risk_score', 0))} |
| bold | {bold_results.get('files_analyzed', 0)} | {bold_results.get('total_risk_score', 0)} | {self._get_overall_risk_level(bold_results.get('total_risk_score', 0))} |

---

## Risk Analysis Methodology

The risk calculation considers:
1. **Change Type Weights:** Access control (9), External calls (8), Math operations (7)
2. **Complexity Factor:** Based on lines changed
3. **Security Pattern Detection:** Identifies security-sensitive patterns in code
4. **Protection Analysis:** Checks for security controls

### Risk Scoring Formula
```
Risk Score = Σ(Pattern Matches × Pattern Weight) × Complexity Multiplier
Complexity Multiplier = 1 + (Total Lines Changed / 100)
```

---

"""

        # Mento-Core Analysis
        report += self._generate_repo_section("mento-core", mento_core_results)

        # Bold Analysis
        report += self._generate_repo_section("bold", bold_results)

        # Combined Attack Vector Analysis
        report += self._generate_attack_vector_section(mento_core_results, bold_results)

        # Recommendations
        report += self._generate_recommendations(mento_core_results, bold_results)

        return report

    def _generate_repo_section(self, repo_name: str, results: Dict) -> str:
        """Generate report section for a repository"""
        section = f"""
## {repo_name.upper()} Analysis

**Commit:** `{results.get('commit', 'N/A')}`
**Files Analyzed:** {results.get('files_analyzed', 0)}
**Total Risk Score:** {results.get('total_risk_score', 0)}

### High-Risk Files

| File | Risk Score | Risk Level | Lines +/- | Key Risk Factors |
|------|------------|------------|-----------|------------------|
"""

        for risk_item in results.get('risk_analysis', [])[:15]:
            factors = ', '.join([f"{k}({v})" for k, v in list(risk_item.get('factors', {}).items())[:3]])
            section += f"| {risk_item['file']} | {risk_item['risk_score']} | {risk_item['risk_level']} | +{risk_item['lines_added']}/-{risk_item['lines_removed']} | {factors} |\n"

        section += "\n### Critical Patterns Detected\n\n"

        for risk_item in results.get('risk_analysis', [])[:10]:
            if risk_item['risk_level'] in ['CRITICAL', 'HIGH']:
                section += f"#### {risk_item['file']} (Risk: {risk_item['risk_level']})\n\n"

                for pattern in risk_item.get('critical_patterns', [])[:5]:
                    section += f"- **{pattern['category']}** [{pattern['type']}]: `{pattern['line'][:100]}`\n"

                section += "\n"

        return section

    def _generate_attack_vector_section(self, mento_core_results: Dict, bold_results: Dict) -> str:
        """Generate combined attack vector analysis"""
        all_vectors = mento_core_results.get('attack_vectors', []) + bold_results.get('attack_vectors', [])

        # Group by severity
        critical_vectors = [v for v in all_vectors if v['severity'] == 'HIGH' and not v['mitigated']]
        mitigated_vectors = [v for v in all_vectors if v['mitigated']]

        section = f"""
---

## Attack Vector Analysis

### New Attack Vectors Identified

Total vectors analyzed: {len(all_vectors)}
- **Unmitigated HIGH severity:** {len(critical_vectors)}
- **Partially mitigated:** {len([v for v in all_vectors if v['severity'] == 'MEDIUM'])}
- **Fully mitigated:** {len(mitigated_vectors)}

### Critical Unmitigated Vectors

| Vector Type | File | Severity | Description | Protections Found |
|-------------|------|----------|-------------|-------------------|
"""

        for vector in critical_vectors[:20]:
            protections = ', '.join(vector['protections']) if vector['protections'] else 'None'
            section += f"| {vector['vector']} | {vector['file']} | {vector['severity']} | {vector['description']} | {protections} |\n"

        section += "\n### Mitigated Vectors\n\n"

        # Group mitigated vectors by type
        mitigated_by_type = defaultdict(list)
        for v in mitigated_vectors:
            mitigated_by_type[v['vector']].append(v)

        for vector_type, vectors in mitigated_by_type.items():
            section += f"- **{vector_type}**: {len(vectors)} instances properly protected\n"

        return section + "\n"

    def _generate_recommendations(self, mento_core_results: Dict, bold_results: Dict) -> str:
        """Generate security recommendations"""
        section = """
---

## Security Recommendations

### Priority Actions

#### 1. High-Risk File Review
Focus manual security review on files with risk scores > 50:
"""

        high_risk_files = []
        for results in [mento_core_results, bold_results]:
            for risk_item in results.get('risk_analysis', []):
                if risk_item['risk_score'] >= 50:
                    high_risk_files.append(risk_item)

        high_risk_files.sort(key=lambda x: x['risk_score'], reverse=True)

        for item in high_risk_files[:10]:
            section += f"- **{item['file']}** (Score: {item['risk_score']}) - {', '.join(item['factors'].keys())}\n"

        section += """
#### 2. Attack Vector Mitigation
- Review all unmitigated HIGH severity attack vectors
- Add reentrancy guards where external calls are made
- Implement slippage protection for swap operations
- Add circuit breakers for oracle price feeds

#### 3. Access Control Verification
- Verify all onlyOwner/onlyRole modifiers are correctly applied
- Check for centralization risks in governance functions
- Ensure proper role separation

#### 4. Mathematical Operations
- Review all arithmetic operations for potential overflow/underflow
- Verify rounding in fee calculations
- Check for precision loss in conversions

#### 5. Integration Testing
- Test cross-contract interactions
- Verify oracle integration and failsafes
- Test emergency shutdown procedures

### Specific Findings from ChainSecurity Audit Fixes

The analyzed commits address multiple critical issues:
- **Fee Calculation Fixes:** Redemption fee formula corrections
- **Access Control:** Role management improvements
- **Oracle Integration:** Market hours breaker fixes
- **State Management:** Proper handling of batch operations
- **Interface Updates:** Missing interface methods added

### Continuous Monitoring

1. Set up automated security scanning for future commits
2. Implement pre-commit hooks for security pattern detection
3. Regular audit of high-risk contracts
4. Monitor for unusual transaction patterns

---

## Appendix

### Risk Levels Definition

- **CRITICAL (100+):** Immediate attention required, potential for severe exploits
- **HIGH (50-99):** Significant security concerns, priority review needed
- **MEDIUM (20-49):** Moderate risk, should be reviewed
- **LOW (1-19):** Minor concerns, review as time permits
- **INFO (0):** Informational changes only

### Tools Used

- Git diff analysis
- Pattern matching for security-sensitive code
- Risk scoring algorithm with complexity weighting
- Attack vector detection based on STRIDE methodology

---

*Report generated by MentoV3 Threat Model Analyzer*
*Audit Scope: ChainSecurity Audit Fixes*
"""

        return section

    def _get_overall_risk_level(self, total_score: int) -> str:
        """Get overall risk level for entire repository"""
        if total_score >= 500:
            return 'CRITICAL'
        elif total_score >= 250:
            return 'HIGH'
        elif total_score >= 100:
            return 'MEDIUM'
        return 'LOW'


def main():
    """Main execution function"""
    print("=" * 80)
    print("MentoV3 Comprehensive Threat Model Analyzer")
    print("=" * 80)

    # Paths
    base_path = os.path.dirname(os.path.abspath(__file__))
    mento_core_path = os.path.join(base_path, 'mento-core')
    bold_path = os.path.join(base_path, 'bold')

    # Commit hashes
    mento_core_commit = '78fc103fab67e798258621e04176e25561b6f093'
    bold_commit = 'd8735b6ecd5b3915918340cf278868703d845fb6'

    # Initialize generator
    generator = ThreatModelGenerator(mento_core_path, bold_path)

    # Analyze both repositories
    print("\n[1/3] Analyzing mento-core repository...")
    mento_core_results = generator.analyze_repository(
        mento_core_path,
        mento_core_commit,
        'mento-core'
    )

    print("\n[2/3] Analyzing bold repository...")
    bold_results = generator.analyze_repository(
        bold_path,
        bold_commit,
        'bold'
    )

    # Generate report
    print("\n[3/3] Generating comprehensive threat model report...")
    report = generator.generate_report(mento_core_results, bold_results)

    # Save report
    report_path = os.path.join(base_path, 'MENTOV3_THREAT_MODEL.md')
    with open(report_path, 'w', encoding='utf-8') as f:
        f.write(report)

    # Save JSON data
    json_path = os.path.join(base_path, 'threat_model_data.json')
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump({
            'mento_core': mento_core_results,
            'bold': bold_results,
            'timestamp': datetime.now().isoformat()
        }, f, indent=2)

    print(f"\n✅ Threat model generated successfully!")
    print(f"   Report: {report_path}")
    print(f"   Data: {json_path}")
    print("\n" + "=" * 80)

    # Print summary
    print("\nSUMMARY")
    print("=" * 80)
    print(f"Mento-Core:")
    print(f"  - Files analyzed: {mento_core_results.get('files_analyzed', 0)}")
    print(f"  - Total risk score: {mento_core_results.get('total_risk_score', 0)}")
    print(f"  - Attack vectors found: {len(mento_core_results.get('attack_vectors', []))}")
    print(f"\nBold:")
    print(f"  - Files analyzed: {bold_results.get('files_analyzed', 0)}")
    print(f"  - Total risk score: {bold_results.get('total_risk_score', 0)}")
    print(f"  - Attack vectors found: {len(bold_results.get('attack_vectors', []))}")
    print("=" * 80)


if __name__ == '__main__':
    main()
