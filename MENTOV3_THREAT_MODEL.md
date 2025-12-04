# MentoV3 Comprehensive Threat Model Report
**Generated:** 2025-11-29
**Audit Scope:** ChainSecurity Audit Fixes

---

## Executive Summary

This threat model analyzes the security implications of changes introduced in the ChainSecurity audit fixes for both mento-core and bold repositories.

### Overall Risk Assessment

| Repository | Files Changed | Total Risk Score | Risk Level |
|------------|---------------|------------------|------------|
| mento-core | 112 | 50738 | CRITICAL |
| bold | 20 | 4429 | CRITICAL |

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


## MENTO-CORE Analysis

**Commit:** `78fc103fab67e798258621e04176e25561b6f093`
**Files Analyzed:** 112
**Total Risk Score:** 50738

### High-Risk Files

| File | Risk Score | Risk Level | Lines +/- | Key Risk Factors |
|------|------------|------------|-----------|------------------|
| test/unit/swap/ReserveV2.t.sol | 13620 | CRITICAL | +903/-0 | math_operation(1), new_function(53), state_change(170) |
| test/integration/v3/FPMMTradingLimits.t.sol | 7496 | CRITICAL | +513/-0 | oracle_interaction(4), state_change(112), new_function(13) |
| test/integration/v3/CDPFPMM.t.sol | 6267 | CRITICAL | +246/-56 | oracle_interaction(130), state_change(41), new_function(6) |
| test/unit/libraries/TradingLimitsV2.t.sol | 3163 | CRITICAL | +99/-91 | state_change(51), math_operation(110), new_function(3) |
| test/integration/v3/OracleAdapter.t.sol | 2764 | CRITICAL | +174/-0 | oracle_interaction(69), state_change(19), new_function(5) |
| test/unit/tokens/StableTokenV3.t.sol | 2364 | CRITICAL | +132/-80 | state_change(47), fee_calculation(62), math_operation(7) |
| test/integration/v3/MentoV2Deployer.sol | 2174 | CRITICAL | +181/-0 | oracle_interaction(32), state_change(62), fee_calculation(22) |
| contracts/swap/ReserveV2.sol | 1916 | CRITICAL | +314/-0 | math_operation(1), fee_calculation(3), modifier_change(4) |
| test/integration/v3/OracleAdapterDeployer.sol | 1835 | CRITICAL | +114/-16 | oracle_interaction(67), state_change(10), fee_calculation(22) |
| test/integration/v3/VirtualPool.t.sol | 1719 | CRITICAL | +253/-0 | oracle_interaction(4), state_change(70), new_function(7) |
| contracts/swap/FPMM.sol | 1456 | CRITICAL | +69/-17 | math_operation(6), oracle_interaction(75), state_change(19) |
| contracts/interfaces/IReserveV2.sol | 956 | CRITICAL | +300/-0 | math_operation(1), interface_change(1), state_change(20) |
| test/integration/v3/TestStorage.sol | 527 | CRITICAL | +94/-25 | oracle_interaction(18), state_change(7), fee_calculation(6) |
| contracts/swap/virtual/VirtualPoolFactory.sol | 466 | CRITICAL | +106/-8 | math_operation(2), state_change(34) |
| test/integration/v3/LiquidityStrategyDeployer.sol | 397 | CRITICAL | +128/-48 | state_change(24) |

### Critical Patterns Detected

#### test/unit/swap/ReserveV2.t.sol (Risk: CRITICAL)

- **math_operation** [added]: `+// SPDX-License-Identifier: GPL-3.0-or-later`
- **new_function** [added]: `+  function setUp() public {`
- **state_change** [added]: `+    owner = makeAddr("owner");`
- **state_change** [added]: `+    notOwner = makeAddr("notOwner");`
- **state_change** [added]: `+    reserveManagerSpender = makeAddr("reserveManagerSpender");`

#### test/integration/v3/FPMMTradingLimits.t.sol (Risk: CRITICAL)

- **oracle_interaction** [added]: `+import { OracleAdapterDeployer } from "test/integration/v3/OracleAdapterDeployer.sol";`
- **oracle_interaction** [added]: `+  OracleAdapterDeployer,`
- **state_change** [added]: `+  address public trader = makeAddr("trader");`
- **state_change** [added]: `+  address public lpProvider = makeAddr("lpProvider");`
- **state_change** [added]: `+  uint256 constant L0_WINDOW = 5 minutes;`

#### test/integration/v3/CDPFPMM.t.sol (Risk: CRITICAL)

- **oracle_interaction** [added]: `+  OracleAdapterDeployer,`
- **state_change** [added]: `+  /// forge-config: default.fuzz.runs = 10000`
- **new_function** [added]: `+  function testFuzz_expansionIntegrationTest(uint256 fpmmDebt, uint256 fpmmColl, uint256 spDebt) pu`
- **state_change** [added]: `+    fpmmDebt = bound(fpmmDebt, 3000e18, 100_000_000e18);`
- **math_operation** [added]: `+    fpmmColl = bound(fpmmColl, (fpmmDebt * 25) / 10, 1_000_000_000e18);`

#### test/unit/libraries/TradingLimitsV2.t.sol (Risk: CRITICAL)

- **state_change** [added]: `+    config.decimals = decimals;`
- **state_change** [added]: `+    config.decimals = decimals;`
- **state_change** [added]: `+    config.decimals = decimals;`
- **state_change** [added]: `+    config.decimals = decimals;`
- **state_change** [added]: `+    ITradingLimitsV2.Config memory config = configL0(1000, 18);`

#### test/integration/v3/OracleAdapter.t.sol (Risk: CRITICAL)

- **oracle_interaction** [added]: `+import { OracleAdapterDeployer } from "test/integration/v3/OracleAdapterDeployer.sol";`
- **oracle_interaction** [added]: `+import { IOracleAdapter } from "contracts/interfaces/IOracleAdapter.sol";`
- **oracle_interaction** [added]: `+contract OracleAdapterIntegrationTest is OracleAdapterDeployer {`
- **oracle_interaction** [added]: `+  // Sorted oracles always returns 1e24 as the denominator, which is then divided by 1e6 in the Ora`
- **state_change** [added]: `+  uint256 constant DENOMINATOR = 1e18;`

#### test/unit/tokens/StableTokenV3.t.sol (Risk: CRITICAL)

- **state_change** [added]: `+    _HASHED_VERSION = keccak256(bytes("3"));`
- **fee_calculation** [added]: `+      address(0), // gatewayFeeRecipient will always be 0`
- **math_operation** [added]: `+      0, // gatewayFee will always be 0`
- **fee_calculation** [added]: `+      0, // gatewayFee will always be 0`
- **fee_calculation** [added]: `+    assertEq(token.totalSupply(), tokenSupplyBefore + refund + tipTxFee + baseTxFee);`

#### test/integration/v3/MentoV2Deployer.sol (Risk: CRITICAL)

- **oracle_interaction** [added]: `+import { ISortedOracles } from "contracts/interfaces/ISortedOracles.sol";`
- **oracle_interaction** [added]: `+  bool private _oraclesConfigured;`
- **oracle_interaction** [added]: `+    _configureOracles();`
- **state_change** [added]: `+    $mentoV2.deployed = true;`
- **state_change** [added]: `+    IReserve reserve = IReserve(deployCode("Reserve", abi.encode(true)));`

#### contracts/swap/ReserveV2.sol (Risk: CRITICAL)

- **math_operation** [added]: `+// SPDX-License-Identifier: GPL-3.0-or-later`
- **fee_calculation** [added]: `+import { SafeERC20 } from "openzeppelin-contracts/contracts/token/ERC20/utils/SafeERC20.sol";`
- **fee_calculation** [added]: `+  using SafeERC20 for IERC20;`
- **modifier_change** [added]: `+  modifier onlyReserveManagerSpender() {`
- **modifier_change** [added]: `+  modifier onlyLiquidityStrategySpender() {`

#### test/integration/v3/OracleAdapterDeployer.sol (Risk: CRITICAL)

- **oracle_interaction** [added]: `+import { ISortedOracles } from "contracts/interfaces/ISortedOracles.sol";`
- **oracle_interaction** [added]: `+import { MarketHoursBreaker } from "contracts/oracles/breakers/MarketHoursBreaker.sol";`
- **oracle_interaction** [added]: `+    _deploySortedOracles();`
- **oracle_interaction** [added]: `+      address($oracle.sortedOracles),`
- **oracle_interaction** [added]: `+      address($oracle.breakerBox),`

#### test/integration/v3/VirtualPool.t.sol (Risk: CRITICAL)

- **oracle_interaction** [added]: `+import { OracleAdapterDeployer } from "test/integration/v3/OracleAdapterDeployer.sol";`
- **oracle_interaction** [added]: `+  OracleAdapterDeployer,`
- **state_change** [added]: `+  address internal minter = makeAddr("minter");`
- **new_function** [added]: `+  function setUp() public {`
- **oracle_interaction** [added]: `+    _deployOracleAdapter();`


## BOLD Analysis

**Commit:** `d8735b6ecd5b3915918340cf278868703d845fb6`
**Files Analyzed:** 20
**Total Risk Score:** 4429

### High-Risk Files

| File | Risk Score | Risk Level | Lines +/- | Key Risk Factors |
|------|------------|------------|-----------|------------------|
| contracts/test/TestContracts/StableTokenV3.sol | 2120 | CRITICAL | +292/-0 | math_operation(1), modifier_change(4), access_control(5) |
| contracts/test/systemParams.t.sol | 466 | CRITICAL | +110/-21 | new_function(5), state_change(14), math_operation(9) |
| contracts/src/tokens/StableTokenV3.sol | 355 | CRITICAL | +0/-295 |  |
| contracts/test/TestContracts/Deployment.t.sol | 346 | CRITICAL | +64/-35 | state_change(15), math_operation(12) |
| contracts/test/interestBatchManagement.t.sol | 299 | CRITICAL | +105/-0 | new_function(2), state_change(11), fee_calculation(4) |
| contracts/test/FXPriceFeed.t.sol | 237 | CRITICAL | +27/-0 | new_function(3), fee_calculation(19), state_change(3) |
| contracts/test/swapCollateralForStable.t.sol | 169 | CRITICAL | +65/-0 | new_function(2), math_operation(3), state_change(12) |
| contracts/src/PriceFeeds/FXPriceFeed.sol | 163 | CRITICAL | +14/-0 | fee_calculation(18), access_control(1), new_function(1) |
| contracts/src/BoldToken.sol | 138 | CRITICAL | +0/-131 |  |
| contracts/src/Interfaces/IStableTokenV3.sol | 66 | HIGH | +35/-0 | new_function(5), fee_calculation(4) |
| contracts/src/StabilityPool.sol | 24 | MEDIUM | +12/-5 | state_change(3), event_emission(1) |
| contracts/src/SystemParams.sol | 22 | MEDIUM | +14/-6 | state_change(2), math_operation(1) |
| contracts/script/DeployLiquity2.s.sol | 14 | LOW | +7/-5 | state_change(1), math_operation(1) |
| contracts/src/Interfaces/IStabilityPool.sol | 5 | LOW | +1/-2 | new_function(1) |
| contracts/src/Interfaces/ISystemParams.sol | 5 | LOW | +5/-0 | new_function(1) |

### Critical Patterns Detected

#### contracts/test/TestContracts/StableTokenV3.sol (Risk: CRITICAL)

- **math_operation** [added]: `+// // SPDX-License-Identifier: GPL-3.0-or-later`
- **modifier_change** [added]: `+  modifier onlyVm() {`
- **access_control** [added]: `+    require(msg.sender == address(0), "Only VM can call");`
- **state_change** [added]: `+    require(msg.sender == address(0), "Only VM can call");`
- **state_change** [added]: `+  /* ========================================================= */`

#### contracts/test/systemParams.t.sol (Risk: CRITICAL)

- **new_function** [added]: `+    function testConstructorRevertsWhenRedistPenaltyExceedsMCRBuffer() public {`
- **state_change** [added]: `+        // MCR = 110%, so buffer = 10%. Set redistribution penalty to 11% (exceeds buffer)`
- **state_change** [added]: `+        ISystemParams.LiquidationParams memory liquidationParams = ISystemParams.LiquidationParams(`
- **math_operation** [added]: `+            liquidationPenaltyRedistribution: 11 * _1pct // 11% > (110% - 100%)`
- **fee_calculation** [added]: `+            _getValidRedemptionParams(),`

#### contracts/src/tokens/StableTokenV3.sol (Risk: CRITICAL)

- **security_control_removed** [removed]: `-        require(msg.sender == address(0), "Only VM can call");`
- **security_control_removed** [removed]: `-        require(isMinter[sender], "StableTokenV3: not allowed to mint");`
- **security_control_removed** [removed]: `-        require(isBurner[sender], "StableTokenV3: not allowed to burn");`
- **security_control_removed** [removed]: `-        require(isOperator[sender], "StableTokenV3: not allowed to call only by operator");`
- **security_control_removed** [removed]: `-        require(initialBalanceAddresses.length == initialBalanceValues.length, "Array length mismat`

#### contracts/test/TestContracts/Deployment.t.sol (Risk: CRITICAL)

- **state_change** [added]: `+        vars.bytecode = abi.encodePacked(type(StableTokenV3).creationCode, abi.encode(false));`
- **state_change** [added]: `+        StableTokenV3 stableTokenV3 = new StableTokenV3{salt: SALT}(false);`
- **state_change** [added]: `+        boldToken = IBoldToken(address(stableTokenV3));`
- **math_operation** [added]: `+        address[] memory minters = new address[](vars.numCollaterals * 2);`
- **state_change** [added]: `+        address[] memory minters = new address[](vars.numCollaterals * 2);`

#### contracts/test/interestBatchManagement.t.sol (Risk: CRITICAL)

- **new_function** [added]: `+    function testRemoveFromBatchDeletesInterestBatchManagerOf() public {`
- **state_change** [added]: `+        uint256 troveId = openTroveAndJoinBatchManager();`
- **state_change** [added]: `+        address batchManagerAddress = borrowerOperations.interestBatchManagerOf(troveId);`
- **state_change** [added]: `+        (,,,,,,,, address tmBatchManagerAddress,) = troveManager.Troves(troveId);`
- **new_function** [added]: `+    function testKickFromBatchDeletesInterestBatchManagerOf() public {`

#### contracts/test/FXPriceFeed.t.sol (Risk: CRITICAL)

- **new_function** [added]: `+    function test_setRateFeedID_whenCalledByNonOwner_shouldRevert() initialized public {`
- **fee_calculation** [added]: `+    function test_setRateFeedID_whenCalledByNonOwner_shouldRevert() initialized public {`
- **state_change** [added]: `+        address notOwner = makeAddr("notOwner");`
- **state_change** [added]: `+        address newRateFeedID = makeAddr("newRateFeedID");`
- **fee_calculation** [added]: `+        address newRateFeedID = makeAddr("newRateFeedID");`

#### contracts/test/swapCollateralForStable.t.sol (Risk: CRITICAL)

- **new_function** [added]: `+    function testSwapCollateralForStableRevertsWhenSystemIsShutDown() public {`
- **math_operation** [added]: `+            abi.encode(block.timestamp - 1)`
- **new_function** [added]: `+    function testSwapCollateralForStableWithYieldGains() public {`
- **state_change** [added]: `+        uint256 stableAmount = 2000e18;`
- **state_change** [added]: `+        uint256 yieldAmount = 100e18;`

#### contracts/src/PriceFeeds/FXPriceFeed.sol (Risk: CRITICAL)

- **fee_calculation** [added]: `+    /// @notice Emitted when the rate feed ID is updated`
- **fee_calculation** [added]: `+    /// @param _oldRateFeedID The previous rate feed ID`
- **fee_calculation** [added]: `+    /// @param _newRateFeedID The new rate feed ID`
- **fee_calculation** [added]: `+    event RateFeedIDUpdated(address indexed _oldRateFeedID, address indexed _newRateFeedID);`
- **access_control** [added]: `+    function setRateFeedID(address _newRateFeedID) external onlyOwner {`

#### contracts/src/BoldToken.sol (Risk: CRITICAL)

- **security_control_removed** [removed]: `-    ) external override onlyOwner {`
- **security_control_removed** [removed]: `-    function setCollateralRegistry(address _collateralRegistryAddress) external override onlyOwner `
- **security_control_removed** [removed]: `-        require(`
- **security_control_removed** [removed]: `-        require(`
- **security_control_removed** [removed]: `-        require(`

#### contracts/src/Interfaces/IStableTokenV3.sol (Risk: HIGH)

- **new_function** [added]: `+    function isMinter(address account) external view returns (bool);`
- **new_function** [added]: `+    function isBurner(address account) external view returns (bool);`
- **new_function** [added]: `+    function isOperator(address account) external view returns (bool);`
- **new_function** [added]: `+    function burn(address account, uint256 value) external returns (bool);`
- **fee_calculation** [added]: `+     * @notice Credit gas fees to multiple addresses.`


---

## Attack Vector Analysis

### New Attack Vectors Identified

Total vectors analyzed: 306
- **Unmitigated HIGH severity:** 297
- **Partially mitigated:** 2
- **Fully mitigated:** 7

### Critical Unmitigated Vectors

| Vector Type | File | Severity | Description | Protections Found |
|-------------|------|----------|-------------|-------------------|
| Integer Overflow/Underflow | contracts/interfaces/ICDPLiquidityStrategy.sol | HIGH | Arithmetic operations that could overflow | None |
| Front-running | contracts/interfaces/ICDPLiquidityStrategy.sol | HIGH | Transactions vulnerable to front-running | None |
| Integer Overflow/Underflow | contracts/interfaces/IChainlinkRelayer.sol | HIGH | Arithmetic operations that could overflow | None |
| Price Manipulation | contracts/interfaces/IChainlinkRelayer.sol | HIGH | Oracle or price manipulation vulnerabilities | None |
| Fee Manipulation | contracts/interfaces/IChainlinkRelayer.sol | HIGH | Fee calculation or manipulation issues | None |
| Integer Overflow/Underflow | contracts/interfaces/IFPMM.sol | HIGH | Arithmetic operations that could overflow | None |
| Price Manipulation | contracts/interfaces/IFPMM.sol | HIGH | Oracle or price manipulation vulnerabilities | None |
| Fee Manipulation | contracts/interfaces/IFPMM.sol | HIGH | Fee calculation or manipulation issues | None |
| Integer Overflow/Underflow | contracts/interfaces/IFPMMFactory.sol | HIGH | Arithmetic operations that could overflow | None |
| Price Manipulation | contracts/interfaces/IFPMMFactory.sol | HIGH | Oracle or price manipulation vulnerabilities | None |
| Centralization | contracts/interfaces/IFPMMFactory.sol | HIGH | Centralized control points | None |
| Fee Manipulation | contracts/interfaces/IFPMMFactory.sol | HIGH | Fee calculation or manipulation issues | None |
| Integer Overflow/Underflow | contracts/interfaces/IFeeCurrency.sol | HIGH | Arithmetic operations that could overflow | None |
| Fee Manipulation | contracts/interfaces/IFeeCurrency.sol | HIGH | Fee calculation or manipulation issues | None |
| Integer Overflow/Underflow | contracts/interfaces/ILiquidityStrategy.sol | HIGH | Arithmetic operations that could overflow | None |
| Integer Overflow/Underflow | contracts/interfaces/IMedianDeltaBreaker.sol | HIGH | Arithmetic operations that could overflow | None |
| Fee Manipulation | contracts/interfaces/IMedianDeltaBreaker.sol | HIGH | Fee calculation or manipulation issues | None |
| Integer Overflow/Underflow | contracts/interfaces/IReserveLiquidityStrategy.sol | HIGH | Arithmetic operations that could overflow | None |
| Integer Overflow/Underflow | contracts/interfaces/IReserveV2.sol | HIGH | Arithmetic operations that could overflow | None |
| Integer Overflow/Underflow | contracts/interfaces/ISortedOracles.sol | HIGH | Arithmetic operations that could overflow | None |

### Mitigated Vectors

- **Reentrancy**: 1 instances properly protected
- **Front-running**: 4 instances properly protected
- **Price Manipulation**: 2 instances properly protected


---

## Security Recommendations

### Priority Actions

#### 1. High-Risk File Review
Focus manual security review on files with risk scores > 50:
- **test/unit/swap/ReserveV2.t.sol** (Score: 13620) - math_operation, new_function, state_change, event_emission
- **test/integration/v3/FPMMTradingLimits.t.sol** (Score: 7496) - oracle_interaction, state_change, new_function, fee_calculation, math_operation
- **test/integration/v3/CDPFPMM.t.sol** (Score: 6267) - oracle_interaction, state_change, new_function, math_operation, fee_calculation
- **test/unit/libraries/TradingLimitsV2.t.sol** (Score: 3163) - state_change, math_operation, new_function
- **test/integration/v3/OracleAdapter.t.sol** (Score: 2764) - oracle_interaction, state_change, new_function, math_operation, fee_calculation
- **test/unit/tokens/StableTokenV3.t.sol** (Score: 2364) - state_change, fee_calculation, math_operation, new_function
- **test/integration/v3/MentoV2Deployer.sol** (Score: 2174) - oracle_interaction, state_change, fee_calculation, math_operation
- **contracts/test/TestContracts/StableTokenV3.sol** (Score: 2120) - math_operation, modifier_change, access_control, state_change, new_function, fee_calculation, event_emission
- **contracts/swap/ReserveV2.sol** (Score: 1916) - math_operation, fee_calculation, modifier_change, state_change, new_function, access_control, event_emission
- **test/integration/v3/OracleAdapterDeployer.sol** (Score: 1835) - oracle_interaction, state_change, fee_calculation, math_operation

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
