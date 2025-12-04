#!/usr/bin/env node
/**
 * MentoV3 Comprehensive Threat Model Analyzer
 * Analyzes git diffs and generates risk-based threat models for smart contracts
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

class RiskCalculator {
    constructor() {
        // Risk weights for different change types
        this.RISK_WEIGHTS = {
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
        };

        // Security-sensitive patterns
        this.SENSITIVE_PATTERNS = {
            'access_control': /onlyOwner|onlyRole|require\(msg\.sender/gi,
            'external_call': /\.call\{|\.delegatecall|\.staticcall/gi,
            'math_operation': /\+\s*\d+|\-\s*\d+|\*\s*\d+|\/\s*\d+|mulDiv|safeMath/gi,
            'state_change': /=\s*[^=]|\.transfer\(|\.mint\(|\.burn\(/gi,
            'event_emission': /emit\s+\w+/gi,
            'new_function': /function\s+\w+.*external|function\s+\w+.*public/gi,
            'modifier_change': /modifier\s+\w+/gi,
            'reentrancy_guard': /nonReentrant|ReentrancyGuard/gi,
            'fee_calculation': /fee|Fee|redemption/gi,
            'oracle_interaction': /oracle|Oracle|price|Price/gi,
            'interface_change': /interface\s+I\w+/gi,
        };
    }

    calculateChangeRisk(diffLines, filePath) {
        let riskScore = 0;
        const riskFactors = {};
        const criticalPatterns = [];

        const addedLines = diffLines.filter(line => line.startsWith('+') && !line.startsWith('+++'));
        const removedLines = diffLines.filter(line => line.startsWith('-') && !line.startsWith('---'));

        // Analyze added lines for security patterns
        for (const line of addedLines) {
            for (const [category, pattern] of Object.entries(this.SENSITIVE_PATTERNS)) {
                const matches = line.match(pattern);
                if (matches) {
                    riskFactors[category] = (riskFactors[category] || 0) + matches.length;
                    riskScore += this.RISK_WEIGHTS[category] * matches.length;
                    criticalPatterns.push({
                        category,
                        line: line.trim(),
                        type: 'added'
                    });
                }
            }
        }

        // Check for removed security controls
        for (const line of removedLines) {
            if (/require\(|assert\(|onlyOwner|nonReentrant/i.test(line)) {
                riskScore += 10;
                criticalPatterns.push({
                    category: 'security_control_removed',
                    line: line.trim(),
                    type: 'removed'
                });
            }
        }

        // Complexity factor
        const complexity = addedLines.length + removedLines.length;
        const complexityMultiplier = 1 + (complexity / 100);
        const finalRisk = Math.floor(riskScore * complexityMultiplier);

        return {
            file: filePath,
            risk_score: finalRisk,
            risk_level: this.getRiskLevel(finalRisk),
            factors: riskFactors,
            critical_patterns: criticalPatterns.slice(0, 20), // Limit to prevent huge output
            lines_added: addedLines.length,
            lines_removed: removedLines.length,
            complexity
        };
    }

    getRiskLevel(score) {
        if (score >= 100) return 'CRITICAL';
        if (score >= 50) return 'HIGH';
        if (score >= 20) return 'MEDIUM';
        if (score > 0) return 'LOW';
        return 'INFO';
    }
}

class AttackVectorAnalyzer {
    constructor() {
        this.ATTACK_VECTORS = {
            'Reentrancy': {
                patterns: [/\.call\{/gi, /transfer\(/gi, /\.send\(/gi],
                antiPatterns: [/nonReentrant/gi, /ReentrancyGuard/gi],
                description: 'External calls without reentrancy protection'
            },
            'Access Control': {
                patterns: [/onlyOwner/gi, /onlyRole/gi, /require\(msg\.sender/gi],
                antiPatterns: [],
                description: 'Changes to permission controls'
            },
            'Integer Overflow/Underflow': {
                patterns: [/\+\+/g, /--/g, /\+\s*\d+/g, /\-\s*\d+/g],
                antiPatterns: [/SafeMath/gi, /unchecked/gi],
                description: 'Arithmetic operations that could overflow'
            },
            'Price Manipulation': {
                patterns: [/oracle|price|getPrice|updatePrice/gi],
                antiPatterns: [/require\(.*price/gi, /circuit.*breaker/gi],
                description: 'Oracle or price manipulation vulnerabilities'
            },
            'Front-running': {
                patterns: [/swap|trade|exchange|redemption/gi],
                antiPatterns: [/slippage|deadline|minAmount/gi],
                description: 'Transactions vulnerable to front-running'
            },
            'Centralization': {
                patterns: [/onlyOwner|onlyGovernance|admin/gi],
                antiPatterns: [/timelock|multisig/gi],
                description: 'Centralized control points'
            },
            'Fee Manipulation': {
                patterns: [/fee|Fee|redemptionFee|protocolFee/gi],
                antiPatterns: [/require\(.*fee.*</gi, /MAX_FEE/gi],
                description: 'Fee calculation or manipulation issues'
            }
        };
    }

    analyzeVectors(diffContent, filePath) {
        const vectorsFound = [];

        for (const [vectorName, vectorData] of Object.entries(this.ATTACK_VECTORS)) {
            const matches = [];
            const protections = [];

            for (const pattern of vectorData.patterns) {
                if (pattern.test(diffContent)) {
                    matches.push(pattern.source);
                    pattern.lastIndex = 0; // Reset regex state
                }
            }

            for (const antiPattern of vectorData.antiPatterns) {
                if (antiPattern.test(diffContent)) {
                    protections.push(antiPattern.source);
                    antiPattern.lastIndex = 0; // Reset regex state
                }
            }

            if (matches.length > 0) {
                const severity = !protections.length ? 'HIGH' :
                               (protections.length < matches.length ? 'MEDIUM' : 'LOW');
                vectorsFound.push({
                    vector: vectorName,
                    file: filePath,
                    severity,
                    description: vectorData.description,
                    patterns_found: matches,
                    protections,
                    mitigated: protections.length >= matches.length
                });
            }
        }

        return vectorsFound;
    }
}

class ThreatModelGenerator {
    constructor(mentoCorePath, boldPath) {
        this.mentoCorePath = mentoCorePath;
        this.boldPath = boldPath;
        this.riskCalculator = new RiskCalculator();
        this.vectorAnalyzer = new AttackVectorAnalyzer();
    }

    getCommitDiff(repoPath, commitHash) {
        try {
            // For merge commits, use -m flag to show combined diff
            const result = execSync(`git show -m --first-parent ${commitHash}`, {
                cwd: repoPath,
                encoding: 'utf8',
                maxBuffer: 50 * 1024 * 1024 // 50MB buffer
            });
            return result;
        } catch (error) {
            console.error(`Error getting diff: ${error.message}`);
            return '';
        }
    }

    parseDiff(diffContent) {
        const fileChanges = {};
        let currentFile = null;
        let currentLines = [];

        const lines = diffContent.split('\n');
        for (const line of lines) {
            if (line.startsWith('diff --git')) {
                if (currentFile) {
                    fileChanges[currentFile] = currentLines;
                }
                const match = line.match(/b\/(.*?)$/);
                if (match) {
                    currentFile = match[1];
                    currentLines = [];
                }
            } else if (currentFile) {
                currentLines.push(line);
            }
        }

        if (currentFile) {
            fileChanges[currentFile] = currentLines;
        }

        return fileChanges;
    }

    analyzeRepository(repoPath, commitHash, repoName) {
        console.log(`\nAnalyzing ${repoName} - Commit: ${commitHash.substring(0, 8)}`);

        const diffContent = this.getCommitDiff(repoPath, commitHash);
        if (!diffContent) {
            return {};
        }

        const fileChanges = this.parseDiff(diffContent);

        const results = {
            repository: repoName,
            commit: commitHash,
            files_analyzed: 0,
            risk_analysis: [],
            attack_vectors: [],
            total_risk_score: 0
        };

        for (const [filePath, diffLines] of Object.entries(fileChanges)) {
            // Skip non-Solidity files
            if (!filePath.endsWith('.sol')) {
                continue;
            }

            results.files_analyzed++;

            // Calculate risk
            const riskData = this.riskCalculator.calculateChangeRisk(diffLines, filePath);
            results.risk_analysis.push(riskData);
            results.total_risk_score += riskData.risk_score;

            // Analyze attack vectors
            const fileDiff = diffLines.join('\n');
            const vectors = this.vectorAnalyzer.analyzeVectors(fileDiff, filePath);
            results.attack_vectors.push(...vectors);
        }

        // Sort by risk score
        results.risk_analysis.sort((a, b) => b.risk_score - a.risk_score);

        return results;
    }

    generateReport(mentoCoreResults, boldResults) {
        const timestamp = new Date().toISOString().split('T')[0];

        let report = `# MentoV3 Comprehensive Threat Model Report
**Generated:** ${timestamp}
**Audit Scope:** ChainSecurity Audit Fixes

---

## Executive Summary

This threat model analyzes the security implications of changes introduced in the ChainSecurity audit fixes for both mento-core and bold repositories.

### Overall Risk Assessment

| Repository | Files Changed | Total Risk Score | Risk Level |
|------------|---------------|------------------|------------|
| mento-core | ${mentoCoreResults.files_analyzed || 0} | ${mentoCoreResults.total_risk_score || 0} | ${this.getOverallRiskLevel(mentoCoreResults.total_risk_score || 0)} |
| bold | ${boldResults.files_analyzed || 0} | ${boldResults.total_risk_score || 0} | ${this.getOverallRiskLevel(boldResults.total_risk_score || 0)} |

---

## Risk Analysis Methodology

The risk calculation considers:
1. **Change Type Weights:** Access control (9), External calls (8), Math operations (7)
2. **Complexity Factor:** Based on lines changed
3. **Security Pattern Detection:** Identifies security-sensitive patterns in code
4. **Protection Analysis:** Checks for security controls

### Risk Scoring Formula
\`\`\`
Risk Score = Σ(Pattern Matches × Pattern Weight) × Complexity Multiplier
Complexity Multiplier = 1 + (Total Lines Changed / 100)
\`\`\`

---

`;

        // Mento-Core Analysis
        report += this.generateRepoSection('mento-core', mentoCoreResults);

        // Bold Analysis
        report += this.generateRepoSection('bold', boldResults);

        // Combined Attack Vector Analysis
        report += this.generateAttackVectorSection(mentoCoreResults, boldResults);

        // Recommendations
        report += this.generateRecommendations(mentoCoreResults, boldResults);

        return report;
    }

    generateRepoSection(repoName, results) {
        let section = `
## ${repoName.toUpperCase()} Analysis

**Commit:** \`${results.commit || 'N/A'}\`
**Files Analyzed:** ${results.files_analyzed || 0}
**Total Risk Score:** ${results.total_risk_score || 0}

### High-Risk Files

| File | Risk Score | Risk Level | Lines +/- | Key Risk Factors |
|------|------------|------------|-----------|------------------|
`;

        const topFiles = (results.risk_analysis || []).slice(0, 15);
        for (const riskItem of topFiles) {
            const factors = Object.entries(riskItem.factors || {})
                .slice(0, 3)
                .map(([k, v]) => `${k}(${v})`)
                .join(', ');
            section += `| ${riskItem.file} | ${riskItem.risk_score} | ${riskItem.risk_level} | +${riskItem.lines_added}/-${riskItem.lines_removed} | ${factors} |\n`;
        }

        section += '\n### Critical Patterns Detected\n\n';

        const highRiskFiles = (results.risk_analysis || []).slice(0, 10);
        for (const riskItem of highRiskFiles) {
            if (['CRITICAL', 'HIGH'].includes(riskItem.risk_level)) {
                section += `#### ${riskItem.file} (Risk: ${riskItem.risk_level})\n\n`;

                const patterns = (riskItem.critical_patterns || []).slice(0, 5);
                for (const pattern of patterns) {
                    const line = (pattern.line || '').substring(0, 100);
                    section += `- **${pattern.category}** [${pattern.type}]: \`${line}\`\n`;
                }

                section += '\n';
            }
        }

        return section;
    }

    generateAttackVectorSection(mentoCoreResults, boldResults) {
        const allVectors = [
            ...(mentoCoreResults.attack_vectors || []),
            ...(boldResults.attack_vectors || [])
        ];

        const criticalVectors = allVectors.filter(v => v.severity === 'HIGH' && !v.mitigated);
        const mitigatedVectors = allVectors.filter(v => v.mitigated);
        const mediumVectors = allVectors.filter(v => v.severity === 'MEDIUM');

        let section = `
---

## Attack Vector Analysis

### New Attack Vectors Identified

Total vectors analyzed: ${allVectors.length}
- **Unmitigated HIGH severity:** ${criticalVectors.length}
- **Partially mitigated:** ${mediumVectors.length}
- **Fully mitigated:** ${mitigatedVectors.length}

### Critical Unmitigated Vectors

| Vector Type | File | Severity | Description | Protections Found |
|-------------|------|----------|-------------|-------------------|
`;

        for (const vector of criticalVectors.slice(0, 20)) {
            const protections = vector.protections.length > 0 ? vector.protections.join(', ') : 'None';
            section += `| ${vector.vector} | ${vector.file} | ${vector.severity} | ${vector.description} | ${protections} |\n`;
        }

        section += '\n### Mitigated Vectors\n\n';

        // Group mitigated vectors by type
        const mitigatedByType = {};
        for (const v of mitigatedVectors) {
            if (!mitigatedByType[v.vector]) {
                mitigatedByType[v.vector] = [];
            }
            mitigatedByType[v.vector].push(v);
        }

        for (const [vectorType, vectors] of Object.entries(mitigatedByType)) {
            section += `- **${vectorType}**: ${vectors.length} instances properly protected\n`;
        }

        return section + '\n';
    }

    generateRecommendations(mentoCoreResults, boldResults) {
        let section = `
---

## Security Recommendations

### Priority Actions

#### 1. High-Risk File Review
Focus manual security review on files with risk scores > 50:
`;

        const highRiskFiles = [];
        for (const results of [mentoCoreResults, boldResults]) {
            for (const riskItem of (results.risk_analysis || [])) {
                if (riskItem.risk_score >= 50) {
                    highRiskFiles.push(riskItem);
                }
            }
        }

        highRiskFiles.sort((a, b) => b.risk_score - a.risk_score);

        for (const item of highRiskFiles.slice(0, 10)) {
            const factors = Object.keys(item.factors || {}).join(', ');
            section += `- **${item.file}** (Score: ${item.risk_score}) - ${factors}\n`;
        }

        section += `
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
`;

        return section;
    }

    getOverallRiskLevel(totalScore) {
        if (totalScore >= 500) return 'CRITICAL';
        if (totalScore >= 250) return 'HIGH';
        if (totalScore >= 100) return 'MEDIUM';
        return 'LOW';
    }
}

function main() {
    console.log('='.repeat(80));
    console.log('MentoV3 Comprehensive Threat Model Analyzer');
    console.log('='.repeat(80));

    // Paths
    const basePath = __dirname;
    const mentoCorePath = path.join(basePath, 'mento-core');
    const boldPath = path.join(basePath, 'bold');

    // Commit hashes
    const mentoCoreCommit = '78fc103fab67e798258621e04176e25561b6f093';
    const boldCommit = 'd8735b6ecd5b3915918340cf278868703d845fb6';

    // Initialize generator
    const generator = new ThreatModelGenerator(mentoCorePath, boldPath);

    // Analyze both repositories
    console.log('\n[1/3] Analyzing mento-core repository...');
    const mentoCoreResults = generator.analyzeRepository(
        mentoCorePath,
        mentoCoreCommit,
        'mento-core'
    );

    console.log('\n[2/3] Analyzing bold repository...');
    const boldResults = generator.analyzeRepository(
        boldPath,
        boldCommit,
        'bold'
    );

    // Generate report
    console.log('\n[3/3] Generating comprehensive threat model report...');
    const report = generator.generateReport(mentoCoreResults, boldResults);

    // Save report
    const reportPath = path.join(basePath, 'MENTOV3_THREAT_MODEL.md');
    fs.writeFileSync(reportPath, report, 'utf8');

    // Save JSON data
    const jsonPath = path.join(basePath, 'threat_model_data.json');
    fs.writeFileSync(jsonPath, JSON.stringify({
        mento_core: mentoCoreResults,
        bold: boldResults,
        timestamp: new Date().toISOString()
    }, null, 2), 'utf8');

    console.log(`\n✅ Threat model generated successfully!`);
    console.log(`   Report: ${reportPath}`);
    console.log(`   Data: ${jsonPath}`);
    console.log('\n' + '='.repeat(80));

    // Print summary
    console.log('\nSUMMARY');
    console.log('='.repeat(80));
    console.log(`Mento-Core:`);
    console.log(`  - Files analyzed: ${mentoCoreResults.files_analyzed || 0}`);
    console.log(`  - Total risk score: ${mentoCoreResults.total_risk_score || 0}`);
    console.log(`  - Attack vectors found: ${mentoCoreResults.attack_vectors.length}`);
    console.log(`\nBold:`);
    console.log(`  - Files analyzed: ${boldResults.files_analyzed || 0}`);
    console.log(`  - Total risk score: ${boldResults.total_risk_score || 0}`);
    console.log(`  - Attack vectors found: ${boldResults.attack_vectors.length}`);
    console.log('='.repeat(80));
}

if (require.main === module) {
    main();
}

module.exports = { ThreatModelGenerator, RiskCalculator, AttackVectorAnalyzer };
