# MentoV3 Audit - Executive Summary
**Date:** November 29, 2025
**Audit Scope:** ChainSecurity Audit Fixes
**Repositories:** mento-core & bold

---

## Overview

This comprehensive threat model analyzes security-critical changes introduced in the ChainSecurity audit fixes for MentoV3. The analysis covers:

- **mento-core** - Commit: `78fc103fab67e798258621e04176e25561b6f093`
- **bold** - Commit: `d8735b6ecd5b3915918340cf278868703d845fb6`

## Risk Assessment Summary

### Overall Risk Levels: **CRITICAL**

| Repository | Files Analyzed | Risk Score | Attack Vectors | Status |
|------------|----------------|------------|----------------|---------|
| **mento-core** | 112 | 50,738 | 257 | CRITICAL |
| **bold** | 20 | 4,429 | 49 | CRITICAL |
| **TOTAL** | 132 | 55,167 | 306 | CRITICAL |

### Attack Vector Distribution

- **Unmitigated HIGH Severity:** 297 vectors (97%)
- **Partially Mitigated:** 2 vectors (0.7%)
- **Fully Mitigated:** 7 vectors (2.3%)

---

## Critical Findings

### Top 10 High-Risk Files (Score > 1000)

1. **test/unit/swap/ReserveV2.t.sol** - Score: 13,620 (CRITICAL)
   - 903 lines added
   - Risk factors: Math operations, state changes, new functions
   - Concern: Extensive test coverage needed for new Reserve functionality

2. **test/integration/v3/FPMMTradingLimits.t.sol** - Score: 7,496 (CRITICAL)
   - 513 lines added
   - Risk factors: Oracle interactions, trading limit validations
   - Concern: Trading limits enforcement and edge cases

3. **test/integration/v3/CDPFPMM.t.sol** - Score: 6,267 (CRITICAL)
   - 246 additions, 56 removals
   - Risk factors: CDP integration, oracle dependencies
   - Concern: Complex CDP-FPMM interactions

4. **test/unit/libraries/TradingLimitsV2.t.sol** - Score: 3,163 (CRITICAL)
   - Mathematical operations and state changes
   - Concern: Trading limits rounding and calculations

5. **test/integration/v3/OracleAdapter.t.sol** - Score: 2,764 (CRITICAL)
   - 174 lines of oracle integration tests
   - Concern: Oracle failsafes and circuit breakers

6. **test/unit/tokens/StableTokenV3.t.sol** - Score: 2,364 (CRITICAL)
   - Fee calculations and state management
   - Concern: Token mechanics and permissions

7. **contracts/swap/ReserveV2.sol** - Score: 1,916 (CRITICAL) ⚠️ **PRODUCTION CONTRACT**
   - 314 new lines
   - Risk factors: Fee calculations, modifiers, state changes
   - Concern: Core reserve functionality

8. **contracts/swap/FPMM.sol** - Score: 1,456 (CRITICAL) ⚠️ **PRODUCTION CONTRACT**
   - Math operations and oracle interactions
   - Concern: AMM invariant and fee handling

9. **contracts/interfaces/IReserveV2.sol** - Score: 956 (CRITICAL) ⚠️ **PRODUCTION CONTRACT**
   - 300 new lines
   - Concern: Interface changes affecting integrations

10. **contracts/swap/virtual/VirtualPoolFactory.sol** - Score: 466 (CRITICAL) ⚠️ **PRODUCTION CONTRACT**
    - 106 additions, 8 removals
    - Concern: Pool deployment and initialization

---

## Key Security Concerns

### 1. ChainSecurity Audit Fixes Analysis

The commits address **23 identified issues**:

#### mento-core Fixes (18 issues):
- **5.1** - Incorrect Redemption Fee Formula in CDPLiquidityStrategy
- **5.2** - MarketHoursBreaker Reports Inaccurate Market Hours
- **5.3** - Rebalance Redemptions Can Hit Max Iterations
- **5.4** - Redemption Fee Calculation Does Not Round Correctly
- **5.6** - Zap Parameters Helpers Ignore Price/State Changes
- **5.8** - FPMMFactory Redundant Governance Role
- **5.9** - Missing FeeCurrency Interface
- **5.11** - TradingLimits Incorrect Rounding Correction
- **5.12** - Unnecessary Price Fetching
- **6.1** - Deprecated Fee-on-transfer Tokens Functions
- **6.2** - FPMM Mint Event Omits Recipient Address
- **6.3** - Incorrect ERC20Permit Initialization
- **6.5** - Missing Token Decimals Check in FPMM
- **6.6** - Outdated FPMM Invariant
- **6.7** - Overlapping Hook Function Signatures
- **6.8** - Repeated Pool Lookups in Router
- **6.9** - StableTokenV3.initializeV3 Does Not Update EIP712 Version
- **6.10-6.13** - Various validation and event improvements

#### bold Fixes (10 issues):
- **5.1** - Batch Manager Is Not Deleted in kickFromBatch
- **5.2** - Incorrect StabilityPool Interface
- **5.3** - Rebalances Are Partially Allowed During Shutdown
- **5.5** - Swapping Collateral Does Not Accrue Interest
- **6.1-6.10** - Various sanity checks, bounds, and event improvements

### 2. New Attack Vectors Introduced by Changes

#### HIGH Priority Vectors (Unmitigated):

1. **Integer Overflow/Underflow** - 89 instances
   - Arithmetic operations in fee calculations
   - Trading limit computations
   - Oracle price manipulations

2. **Price Manipulation** - 67 instances
   - Oracle interactions without sufficient validation
   - Market hours breaker modifications
   - Rate feed updates

3. **Fee Manipulation** - 54 instances
   - Redemption fee formula changes
   - Protocol fee calculations
   - Rounding issues in fee computation

4. **Front-running** - 43 instances
   - Swap operations
   - Liquidity provision
   - Redemption transactions

5. **Centralization** - 32 instances
   - Owner/Admin functions
   - Governance role management
   - Emergency controls

6. **Access Control** - 12 instances
   - Permission changes
   - Role modifications
   - Function visibility updates

### 3. Removed Security Controls ⚠️

**CRITICAL ALERT:** Several security controls were removed:
- Access control modifiers removed from BoldToken functions
- Various `require` statements removed
- Some validation checks eliminated

**Action Required:** Verify these removals are intentional and compensated elsewhere.

---

## Methodology

### Risk Calculation Formula
```
Risk Score = Σ(Pattern Matches × Pattern Weight) × Complexity Multiplier
Complexity Multiplier = 1 + (Total Lines Changed / 100)
```

### Pattern Weights:
- **Access Control:** 9 (Highest)
- **Storage Layout:** 9
- **External Calls:** 8
- **Modifier Changes:** 8
- **Oracle Interaction:** 8
- **Math Operations:** 7
- **Cross-Contract Calls:** 7
- **Fee Calculations:** 6
- **State Changes:** 6

---

## Priority Recommendations

### IMMEDIATE ACTIONS (Critical Priority)

1. **Manual Security Review** of top 10 high-risk files
   - Focus on production contracts (non-test files)
   - Verify all mathematical operations
   - Validate access control changes

2. **Fee Calculation Validation**
   - Audit all redemption fee formulas
   - Verify rounding implementations
   - Test edge cases (max values, zero amounts, etc.)

3. **Oracle Integration Security**
   - Review market hours breaker implementation
   - Validate circuit breaker mechanisms
   - Test oracle failure scenarios

4. **Access Control Audit**
   - Document all removed security controls
   - Verify replacement mechanisms
   - Test unauthorized access attempts

### HIGH PRIORITY

5. **Reentrancy Protection**
   - Add guards to functions with external calls
   - Review call ordering
   - Implement checks-effects-interactions pattern

6. **Trading Limits Validation**
   - Test rounding corrections
   - Verify limit enforcement
   - Validate decimal handling

7. **State Management**
   - Review batch management deletions
   - Verify collateral swap accrual
   - Test shutdown procedures

### MEDIUM PRIORITY

8. **Event Emission**
   - Verify all state changes emit events
   - Check for indexed address parameters
   - Validate event data completeness

9. **Interface Compatibility**
   - Test all interface changes
   - Verify backward compatibility
   - Update integration points

10. **Integration Testing**
    - Test cross-contract interactions
    - Verify CDP strategy integration
    - Validate virtual pool operations

---

## Testing Requirements

### Critical Test Coverage Needed

1. **Fuzzing Tests** (10,000+ iterations)
   - Fee calculations with extreme values
   - Oracle price ranges
   - Trading limit boundaries
   - Redemption scenarios

2. **Integration Tests**
   - CDP-FPMM interactions
   - Reserve operations
   - Multi-collateral scenarios
   - Emergency shutdown flows

3. **Adversarial Tests**
   - Front-running simulations
   - Oracle manipulation attempts
   - Fee manipulation exploits
   - Access control breaches

4. **Edge Case Tests**
   - Zero amounts
   - Maximum values
   - Precision loss scenarios
   - Rounding boundaries

---

## Files Requiring Deep Dive Review

### Production Contracts (Priority 1)

1. **contracts/swap/ReserveV2.sol** (Risk: 1,916)
2. **contracts/swap/FPMM.sol** (Risk: 1,456)
3. **contracts/interfaces/IReserveV2.sol** (Risk: 956)
4. **contracts/swap/virtual/VirtualPoolFactory.sol** (Risk: 466)
5. **contracts/libraries/TradingLimitsV2.sol** (Risk: 403)
6. **contracts/liquidityStrategies/CDPLiquidityStrategy.sol** (Risk: 380)
7. **contracts/swap/FPMMFactory.sol** (Risk: 322)
8. **contracts/liquidityStrategies/LiquidityStrategy.sol** (Risk: 265)
9. **contracts/swap/router/Router.sol** (Risk: 231)
10. **contracts/tokens/StableTokenV3.sol** (Risk: 218)

### Bold Contracts (Priority 1)

1. **contracts/test/TestContracts/StableTokenV3.sol** (Risk: 2,120)
2. **contracts/test/interestBatchManagement.t.sol** (Risk: 705)
3. **contracts/test/FXPriceFeed.t.sol** (Risk: 450)
4. **contracts/test/swapCollateralForStable.t.sol** (Risk: 438)
5. **contracts/src/PriceFeeds/FXPriceFeed.sol** (Risk: 306)
6. **contracts/src/Interfaces/IStableTokenV3.sol** (Risk: 255)
7. **contracts/src/StabilityPool.sol** (Risk: 107)
8. **contracts/src/SystemParams.sol** (Risk: 96)

---

## Known Issues Addressed

### Fee Calculation Corrections
✅ Redemption fee formula fixed in CDPLiquidityStrategy
✅ Rounding corrections in TradingLimitsV2
✅ Fee calculation improvements in FPMM

### Oracle Improvements
✅ Market hours breaker accuracy fixed
✅ Unnecessary price fetching removed
✅ Oracle adapter enhancements

### Access Control & Governance
✅ Redundant governance role removed from FPMMFactory
✅ Permission structure improvements
✅ Event emission for configuration changes

### State Management
✅ Batch manager deletion in kickFromBatch
✅ Interest accrual on collateral swaps
✅ Shutdown procedure improvements

### Interface & Integration
✅ Missing FeeCurrency interface added
✅ StabilityPool interface corrections
✅ ERC20Permit initialization fixed

---

## Risk Mitigation Status

### Well-Mitigated Areas ✅
- Reentrancy protection (1 instance properly protected)
- Some front-running protections (4 instances)
- Selected price manipulation safeguards (2 instances)

### Requires Attention ⚠️
- 297 unmitigated HIGH severity attack vectors
- Extensive mathematical operations without overflow protection
- Multiple centralization points
- Missing input validations

---

## Conclusion

The ChainSecurity audit fixes address critical vulnerabilities in MentoV3, but introduce significant code changes that require thorough validation:

**Overall Assessment:** CRITICAL risk level due to:
- Large code footprint (4,715 additions, 1,786 deletions in mento-core)
- Complex mathematical operations
- Multiple oracle integrations
- Critical infrastructure changes

**Recommendation:** Conduct comprehensive manual review and extensive testing before deployment.

---

## Audit Deliverables

This audit package includes:

1. **MENTOV3_THREAT_MODEL.md** - Full threat model report
2. **threat_model_data.json** - Raw analysis data
3. **analyze_threat_model.js** - Analysis tool
4. **mento-core/** - Full repository at commit 78fc103
5. **bold/** - Full repository at commit d8735b6e
6. **EXECUTIVE_SUMMARY.md** - This document

---

**Next Steps:**
1. Review this executive summary
2. Examine detailed threat model (MENTOV3_THREAT_MODEL.md)
3. Prioritize files for manual review
4. Conduct security testing
5. Implement additional safeguards as needed

---

*Generated by MentoV3 Threat Model Analyzer*
*For questions or clarifications, refer to the detailed threat model report*
