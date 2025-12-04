# MentoV3 Focused Security Review Guide
## FPMM Drift Detection, Rebalancing & Inventory Management

**Target Scope:** Fixed-Price Market Makers (FPMMs) + Rebalancing + CDP Integration
**ChainSecurity Audit Fixes:** Commits 78fc103 (mento-core) & d8735b6e (bold)

---

## Table of Contents
1. [Critical Security Areas](#critical-security-areas)
2. [Drift Detection Mechanism](#drift-detection-mechanism)
3. [Rebalancing Trigger Logic](#rebalancing-trigger-logic)
4. [Inventory Management](#inventory-management)
5. [CDP Integration](#cdp-integration)
6. [Attack Scenarios](#attack-scenarios)
7. [Testing Requirements](#testing-requirements)

---

## Critical Security Areas

### 🔴 Priority 1: Mathematical Integrity

**Files to Review:**
- `contracts/swap/FPMM.sol:744-758` - Price difference calculation
- `contracts/swap/FPMM.sol:767-816` - Rebalance validation checks
- `contracts/libraries/LiquidityStrategyTypes.sol` - Conversion functions

**What to Look For:**

#### 1. Price Difference Calculation (`_calculatePriceDifference`)

```solidity
// Location: FPMM.sol:744-758
function _calculatePriceDifference(
    uint256 oraclePriceNumerator,
    uint256 oraclePriceDenominator,
    uint256 reservePriceNumerator,
    uint256 reservePriceDenominator
) internal pure returns (uint256 priceDifference, bool reservePriceAboveOraclePrice)
```

**Security Checks:**
- [ ] **Integer Overflow** in cross products:
  ```solidity
  uint256 oracleCrossProduct = oraclePriceNumerator * reservePriceDenominator;
  uint256 reserveCrossProduct = reservePriceNumerator * oraclePriceDenominator;
  ```
  - Verify max values cannot overflow `uint256`
  - Check decimals scaling (max 18 decimals enforced at init)
  - Test with extreme price ratios (e.g., 1:1000000)

- [ ] **Division Precision Loss**:
  ```solidity
  priceDifference = (absolutePriceDiff * BASIS_POINTS_DENOMINATOR) / oracleCrossProduct;
  ```
  - Verify rounding direction doesn't favor attackers
  - Test with small price differences (< 0.01%)
  - Check boundary at rebalance thresholds

- [ ] **Zero Division Protection**:
  - Oracle price validated in `_getRateFeed()` via `getFXRateIfValid()`
  - Reserves checked in `rebalance()` via `InsufficientLiquidity` check
  - **VERIFY**: All code paths validate before division

**Attack Vector:**
```
SCENARIO: Price Manipulation via Precision Loss
1. Attacker identifies threshold boundary (e.g., 100 bps)
2. Manipulates pool to 99.99 bps difference
3. Price difference rounds down to 99 bps
4. Rebalance doesn't trigger when it should
5. Further manipulation possible
```

**Test Cases:**
```solidity
// Test price difference at boundaries
testPriceDifference_AtThreshold()
testPriceDifference_JustBelowThreshold()
testPriceDifference_WithMaxDecimals()
testPriceDifference_WithMinimalDifference()
```

---

### 🔴 Priority 2: Rebalancing Trigger Logic

**Files to Review:**
- `contracts/swap/FPMM.sol:459-520` - Main rebalance function
- `contracts/swap/FPMM.sol:767-816` - Rebalance validation
- `contracts/swap/FPMM.sol:568-584` - Threshold setters

**Critical Code Path Analysis:**

#### A. Rebalance Entry Point

```solidity
// FPMM.sol:459-490
function rebalance(uint256 amount0Out, uint256 amount1Out, bytes calldata data) external nonReentrant
```

**Security Checks:**

1. **Access Control** (Line 462):
   ```solidity
   if (!$.liquidityStrategy[msg.sender]) revert NotLiquidityStrategy();
   ```
   - [ ] Verify only approved strategies can call
   - [ ] Check strategy approval/revocation logic
   - [ ] Test unauthorized rebalance attempts
   - [ ] **CRITICAL**: Review changes in PR #667 to `setLiquidityStrategy()`

2. **Direction Validation** (Line 463):
   ```solidity
   if ((amount0Out > 0) == (amount1Out > 0)) revert OneOutputAmountRequired();
   ```
   - [ ] Verify exactly one token flows out
   - [ ] Check both cannot be zero
   - [ ] Test edge case: `amount0Out = 0, amount1Out = 0`

3. **Liquidity Check** (Line 464):
   ```solidity
   if (amount0Out >= $.reserve0 || amount1Out >= $.reserve1) revert InsufficientLiquidity();
   ```
   - [ ] **Note**: Uses `>=` not `>`
   - [ ] Verify reserves cannot be fully drained
   - [ ] Minimum liquidity enforced elsewhere?

4. **Threshold Enforcement** (Line 489-490):
   ```solidity
   uint256 threshold = swapData.reservePriceAboveOraclePrice ? $.rebalanceThresholdAbove : $.rebalanceThresholdBelow;
   if (swapData.initialPriceDifference < threshold) revert PriceDifferenceTooSmall();
   ```

   **CRITICAL SECURITY QUESTIONS:**

   - [ ] Can thresholds be set to zero? (Max is 1000 bps / 10%)
   - [ ] What happens if oracle is stale but within threshold?
   - [ ] Can an attacker manipulate to just below threshold repeatedly?
   - [ ] Is there a minimum rebalance amount to prevent dust attacks?

**Attack Vector:**
```
SCENARIO: Threshold Manipulation Attack
1. Governance sets rebalanceThresholdAbove = 500 bps (5%)
2. Pool price drifts to 5.1% above oracle
3. Attacker monitors for rebalance transaction
4. Front-runs with large swap to push price to 4.9%
5. Rebalance tx reverts (below threshold)
6. Attacker back-runs to restore position
7. Pool remains imbalanced, drift continues
```

**ChainSecurity Fix Review:**
```
Issue 5.3: "Rebalance Redemptions Can Hit Max Iterations"
- Location: CDPLiquidityStrategy redemption logic
- Fix: Added maxIterations parameter
- REVIEW: Does this prevent DoS? Can attacker force max iterations?
```

---

#### B. Rebalance Validation (`_rebalanceCheck`)

```solidity
// FPMM.sol:767-816
function _rebalanceCheck(SwapData memory swapData) private view returns (uint256 newPriceDifference)
```

**CRITICAL INVARIANTS TO VERIFY:**

##### Invariant 1: Price Difference Must Improve
```solidity
// Line 784
if (newPriceDifference >= swapData.initialPriceDifference) revert PriceDifferenceNotImproved();
```

**Security Analysis:**
- [ ] Can attacker make price "improve" minimally while profiting?
- [ ] What's the minimum improvement required? (No minimum enforced!)
- [ ] Test case: 1000 bps → 999 bps (0.01% improvement)

##### Invariant 2: Direction Flip Constraint
```solidity
// Lines 788-791
if (
  reservePriceAboveOraclePrice != swapData.reservePriceAboveOraclePrice &&
  newPriceDifference > (swapData.initialPriceDifference * $.rebalanceIncentive) / BASIS_POINTS_DENOMINATOR
) revert PriceDifferenceMovedInWrongDirection();
```

**CRITICAL SECURITY ISSUE:**
This allows the price difference to flip direction if the new difference is small enough!

**Example:**
- Initial: Pool price 200 bps ABOVE oracle
- Rebalance incentive: 100 bps (1%)
- Allowed flip: If new price is <200 bps BELOW oracle
- **DANGER**: This could enable manipulation!

**Test Cases Required:**
```solidity
testRebalance_DirectionFlip_WithinIncentive()
testRebalance_DirectionFlip_ExceedsIncentive()
testRebalance_DirectionFlip_AtBoundary()
testRebalance_MultipleFlips_Sequential()
```

**Attack Vector:**
```
SCENARIO: Direction Flip Exploitation
1. Pool: 200 bps above oracle
2. Attacker triggers rebalance that flips to 150 bps BELOW oracle
3. This is allowed if 150 < 200 * 0.01 = 2... NO WAIT
4. Actually: 150 > 2, so this should revert
5. BUT: Comment says "dynamic rebalance fee on redemptions"
6. INVESTIGATE: Can redemption fee make this exploitable?
```

**ChainSecurity Fix Review:**
```
Issue 5.1: "Incorrect Redemption Fee Formula in CDPLiquidityStrategy"
- CRITICAL: This fix changes fee calculation
- MUST VERIFY: Does new formula affect direction flip logic?
- Location: CDPLiquidityStrategy.sol redemption calculations
```

##### Invariant 3: Minimum Amount Enforcement
```solidity
// Lines 793-815
if (swapData.amount0In > 0) {
  uint256 minAmount0In = _convertWithRateAndFee(..., $.rebalanceIncentive, ...);
  if (swapData.amount0In < minAmount0In) revert InsufficientAmount0In();
}
```

**Security Analysis:**
- [ ] Verify rebalance incentive is properly applied (max 1%)
- [ ] Check rounding in `_convertWithRateAndFee()`
- [ ] Test: Can attacker provide exactly minimum to maximize profit?

**Mathematical Formula:**
```
minAmountIn = amountOut * (oraclePrice) * (1 - rebalanceIncentive)
            = amountOut * (oraclePrice) * (9900/10000) // if incentive = 100 bps

Expected: Rebalancer provides AT LEAST oracle value minus incentive
Profit: Rebalancer keeps the incentive
```

**Test Cases:**
```solidity
testRebalance_IncentiveCalculation_Expansion()
testRebalance_IncentiveCalculation_Contraction()
testRebalance_IncentiveCalculation_WithRedemptionFee() // CDP specific
testRebalance_IncentiveCalculation_EdgeCase_1Wei()
```

---

### 🔴 Priority 3: Inventory Management (Direction Determination)

**Files to Review:**
- `contracts/liquidityStrategies/LiquidityStrategy.sol:84-128` - Main rebalance logic
- `contracts/libraries/LiquidityStrategyTypes.sol` - Direction determination
- `contracts/liquidityStrategies/CDPLiquidityStrategy.sol:100-139` - Clamping logic

**Critical Flow:**

#### 1. Direction Determination

```solidity
// LiquidityStrategyTypes.sol
enum Direction {
    Expand,    // Pool price > oracle: Add debt, remove collateral
    Contract   // Pool price < oracle: Add collateral, remove debt
}
```

**Logic:**
```solidity
// From Context.prices:
- poolPriceAbove: bool (reserve price > oracle price?)
- diffBps: uint256 (price difference in basis points)

Direction:
- If poolPriceAbove == true → Expand
- If poolPriceAbove == false → Contract
```

**Security Checks:**
- [ ] Verify direction logic matches economics:
  ```
  Pool Price > Oracle Price:
  - Pool thinks stable is worth MORE than oracle
  - Solution: Add more stable (debt) to pool
  - Take out collateral
  - This should push pool price DOWN toward oracle
  ```

- [ ] **CRITICAL**: Check for sign errors in calculations
- [ ] Test boundary case: price difference = 0
- [ ] Verify no race conditions between price check and execution

#### 2. Expansion Clamping (CDP Strategy)

```solidity
// CDPLiquidityStrategy.sol:100-121
function _clampExpansion(
    LQ.Context memory ctx,
    uint256 idealDebtToExpand,
    uint256 idealCollateralToPay
) internal view override returns (uint256 debtToExpand, uint256 collateralToPay)
```

**Security Analysis:**

**Purpose**: Limit expansion based on available debt in Stability Pool

```solidity
uint256 availableDebtToken = _calculateAvailableDebtInSP(cdpConfigs[ctx.pool]);

if (idealDebtToExpand > availableDebtToken) {
    debtToExpand = availableDebtToken;
    collateralToPay = ctx.convertToCollateralWithFee(
        debtToExpand,
        BPS_DENOMINATOR,
        BPS_DENOMINATOR - ctx.incentiveBps
    );
}
```

**Security Checks:**
- [ ] **Verify**: Collateral recalculated proportionally
- [ ] **Check**: No precision loss in conversion
- [ ] **Test**: What if availableDebtToken = 0?
- [ ] **Test**: What if availableDebtToken = 1 wei?
- [ ] **Verify**: stabilityPoolPercentage correctly applied

**Attack Vector:**
```
SCENARIO: Stability Pool Depletion Attack
1. Attacker monitors Stability Pool balance
2. Front-runs rebalance with SP withdrawal
3. availableDebtToken drops significantly
4. Rebalance executes with clamped amount
5. Pool remains imbalanced
6. Attacker can profit from continued drift
```

**ChainSecurity Fix Review:**
```
Issue 5.5: "Swapping Collateral Does Not Accrue Interest" (bold)
- This affects StabilityPool operations
- VERIFY: Does fix change available debt calculations?
- REVIEW: Interest accrual timing vs rebalance timing
```

#### 3. Contraction Clamping (CDP Strategy)

```solidity
// CDPLiquidityStrategy.sol:132-139
function _clampContraction(
    LQ.Context memory ctx,
    uint256 idealDebtToContract,
    uint256 // idealCollateralToReceive - not used
) internal view override returns (uint256 debtToContract, uint256 collateralToReceive)
```

**CRITICAL SECURITY ISSUE:**

```solidity
debtToContract = _calculateMaxRedeemableDebt(ctx, cdpConfigs[ctx.pool], idealDebtToContract);
return (debtToContract, collateralToReceive);
// ⚠️ collateralToReceive = 0 always!
```

**Security Analysis:**

**Why collateralToReceive is not calculated:**
- Comment: "calculating exact amount depends on number of troves hit"
- Redemptions in Liquity/Bold are sequential through troves
- Actual collateral received determined during execution

**Risks:**
- [ ] Can rebalance fail if collateral < expected?
- [ ] How is slippage protected?
- [ ] What if redemption fee is higher than expected?

**ChainSecurity Fix Review:**
```
Issue 5.1: "Incorrect Redemption Fee Formula"
Issue 5.4: "Redemption Fee Calculation Does Not Round Correctly"

CRITICAL: These fixes DIRECTLY affect contraction calculations!

Old vs New Fee Formula:
- MUST REVIEW: contracts/liquidityStrategies/CDPLiquidityStrategy.sol changes
- MUST TEST: Does new formula prevent manipulation?
- MUST VERIFY: Rounding always safe
```

**Required Deep Dive:**

Look for `_calculateMaxRedeemableDebt` implementation:
```solidity
function _calculateMaxRedeemableDebt(
    LQ.Context memory ctx,
    CDPConfig memory config,
    uint256 idealDebtToContract
) internal view returns (uint256)
```

**What to Check:**
1. Redemption fee calculation formula
2. Fee rounding direction
3. Max iterations protection (Issue 5.3)
4. Minimum debt constraints
5. MCR (Minimum Collateral Ratio) considerations

---

### 🔴 Priority 4: CDP Integration Security

**Files to Review:**
- `contracts/liquidityStrategies/CDPLiquidityStrategy.sol` - Full file
- `bold/contracts/src/StabilityPool.sol` - Swap mechanism
- `bold/contracts/src/SystemParams.sol` - Parameter validation

#### A. Stability Pool Integration (Expansion)

**Callback Implementation:**
```solidity
// CDPLiquidityStrategy._handleCallback
if (cb.dir == LQ.Direction.Expand) {
    // Swap collateral for stable via Stability Pool
    IERC20(cb.collToken).safeTransfer(stabilityPool, collateralOut);
    IStabilityPool(stabilityPool).swapCollateralForStable(...);
}
```

**Security Checks:**

1. **Reentrancy Protection:**
   - [ ] FPMM has `nonReentrant` modifier
   - [ ] LiquidityStrategy has `nonReentrant` modifier
   - [ ] Verify callback cannot be called recursively
   - [ ] Check for cross-function reentrancy

2. **Token Transfer Security:**
   - [ ] Verify collateral transferred BEFORE callback
   - [ ] Check: What if StabilityPool reverts?
   - [ ] Verify: Pool gets repaid even if callback fails
   - [ ] Test: Malicious ERC20 token behavior

3. **State Consistency:**
   ```solidity
   // LiquidityStrategy.sol:112
   poolConfigs[pool].lastRebalance = uint64(block.timestamp);
   IFPMM(pool).rebalance(action.amount0Out, action.amount1Out, hookData);
   ```
   - [ ] **DANGER**: State updated BEFORE external call!
   - [ ] Can attacker exploit if rebalance fails?
   - [ ] Should use checks-effects-interactions?

**ChainSecurity Fix Review:**
```
Issue 5.3: "Rebalances Are Partially Allowed During Shutdown" (bold)
- StabilityPool should block swaps during shutdown
- VERIFY: What happens to in-flight rebalances during shutdown?
- TEST: Race condition between shutdown and rebalance
```

#### B. Collateral Registry Integration (Contraction)

**Redemption Flow:**
```solidity
if (cb.dir == LQ.Direction.Contract) {
    // Redeem stable for collateral via Collateral Registry
    IERC20(cb.debtToken).approve(collateralRegistry, debtOut);
    ICollateralRegistry(collateralRegistry).redeemCollateral(...);
}
```

**Security Checks:**

1. **Redemption Fee Manipulation** (ChainSecurity Issues 5.1, 5.4):

   **Old Formula** (potentially exploitable):
   ```solidity
   // Hypothetical old code
   fee = baseRate + (debtToRedeem / totalDebt) * FACTOR
   collateralToReceive = debtToRedeem * price - fee
   ```

   **Attack**: Manipulate baseRate or split redemptions

   **New Formula** (from fix):
   ```solidity
   // MUST REVIEW: Actual implementation in commit 78fc103
   // Check for:
   // - Proper rounding
   // - Fee caps
   // - Manipulation resistance
   ```

   **Critical Questions:**
   - [ ] How is redemption fee calculated?
   - [ ] Can fee exceed rebalance incentive?
   - [ ] What's the maximum fee possible?
   - [ ] Can attacker force high fees via manipulation?

2. **Iteration Limit** (ChainSecurity Issue 5.3):
   ```solidity
   CDPConfig {
       uint256 maxIterations; // Added in fix
   }
   ```

   **Why needed**: Redemptions iterate through troves

   **Attack without limit:**
   ```
   1. Attacker creates many tiny troves
   2. Redemption must iterate through all
   3. Gas cost exceeds block limit
   4. Rebalance always fails
   ```

   **Verify:**
   - [ ] Is maxIterations enforced?
   - [ ] What happens if redemption needs more iterations?
   - [ ] Can this cause partial rebalances?
   - [ ] Does partial rebalance leave pool in bad state?

3. **Collateral Return Validation:**
   ```solidity
   // After redemption
   uint256 collateralReceived = IERC20(collToken).balanceOf(address(this));
   IERC20(collToken).safeTransfer(pool, collateralReceived);
   ```

   **Checks:**
   - [ ] Verify actual collateral >= minimum expected
   - [ ] Check for slippage protection
   - [ ] Test: What if redemption returns less than needed?
   - [ ] Verify FPMM's rebalance check catches this

---

### 🟡 Priority 5: Oracle Price Feed Security

**Files to Review:**
- `contracts/oracles/OracleAdapter.sol`
- `contracts/oracles/breakers/MarketHoursBreaker.sol` (Issue 5.2 fixed)
- `bold/contracts/src/PriceFeeds/FXPriceFeed.sol` (Issue fixed)

**ChainSecurity Fix:**
```
Issue 5.2: "MarketHoursBreaker Reports Inaccurate Market Hours"
- Location: MarketHoursBreaker.sol
- Impact: Could allow rebalancing when market is closed
- REVIEW: Time zone handling, DST changes
```

**Security Checks:**

1. **Stale Price Protection:**
   ```solidity
   (rateNumerator, rateDenominator) = $.oracleAdapter.getFXRateIfValid($.referenceRateFeedID);
   ```
   - [ ] What defines "valid"?
   - [ ] Maximum staleness allowed?
   - [ ] What if oracle is stale during rebalance?
   - [ ] Fallback mechanism?

2. **Market Hours Enforcement:**
   - [ ] Review fixed implementation
   - [ ] Test edge cases: midnight, DST transitions
   - [ ] Verify: Can't rebalance during market close
   - [ ] Question: Should rebalancing be 24/7 for crypto pairs?

3. **Oracle Manipulation:**
   - [ ] Flash loan price manipulation
   - [ ] Time-weighted average price (TWAP)?
   - [ ] Multiple oracle sources?
   - [ ] Circuit breaker thresholds?

**Attack Scenario:**
```
SCENARIO: Oracle Manipulation for Profitable Rebalance
1. Attacker manipulates oracle price (if possible)
2. Creates artificial drift in FPMM
3. Triggers rebalance at manipulated price
4. Profits from rebalance incentive
5. Oracle price returns to normal
6. Repeats
```

---

## Attack Scenarios

### Scenario 1: MEV Rebalance Front-Running

**Attack Flow:**
```
1. Monitor mempool for rebalance transactions
2. Detect rebalance will move price from 5% drift to 1% drift
3. Front-run with large swap that pushes drift to 6%
4. Original rebalance executes with worse parameters
5. Back-run to capture value
```

**Mitigations to Verify:**
- [ ] Cooldown period between rebalances
- [ ] Maximum rebalance amount limits
- [ ] Slippage protection in rebalance execution

### Scenario 2: Threshold Boundary Manipulation

**Attack Flow:**
```
1. Pool at 4.9% drift (threshold = 5%)
2. Attacker swaps to push to 5.1%
3. Keeper triggers rebalance
4. Attacker front-runs to push back to 4.9%
5. Rebalance fails
6. Repeat to grief system
```

**Mitigations to Verify:**
- [ ] Minimum rebalance size
- [ ] Economic cost to manipulate > profit
- [ ] Multi-block TWAP for drift detection

### Scenario 3: Redemption Fee Exploit

**Attack Flow:**
```
1. Study redemption fee formula
2. Find inputs that minimize fee
3. Trigger rebalance with optimal parameters
4. Receive more collateral than expected
5. FPMM rebalance check fails to catch
6. Profit from the difference
```

**Mitigations to Verify:**
- [ ] Fee formula has no edge cases
- [ ] Minimum fee enforced
- [ ] Rebalance check accounts for max possible fee
- [ ] Collateral received verified

### Scenario 4: Stability Pool Depletion

**Attack Flow:**
```
1. Monitor Stability Pool balance
2. When low, trigger large expansion rebalance
3. Rebalance gets clamped to low SP balance
4. Pool remains imbalanced
5. Drift continues, enabling further attacks
```

**Mitigations to Verify:**
- [ ] Minimum SP balance check before rebalance
- [ ] Rebalance size proportional to available liquidity
- [ ] Circuit breaker if SP too low

### Scenario 5: Cross-Contract Reentrancy

**Attack Flow:**
```
1. Create malicious ERC20 token
2. Add pool with malicious token
3. During rebalance callback, token calls back to FPMM
4. Attempt to drain reserves or manipulate state
```

**Mitigations to Verify:**
- [ ] All state changes before external calls
- [ ] Reentrancy guards on all entry points
- [ ] Token whitelist or validation

---

## Testing Requirements

### Unit Tests - Price Calculation

```solidity
contract FPMMPriceCalculationTest {
    // Boundary conditions
    function testPriceDifference_Zero() public
    function testPriceDifference_MaxUint() public
    function testPriceDifference_Threshold_Above() public
    function testPriceDifference_Threshold_Below() public

    // Precision and rounding
    function testPriceDifference_SmallDifference() public
    function testPriceDifference_LargeDifference() public
    function testPriceDifference_RoundingDirection() public

    // Overflow protection
    function testPriceDifference_MaxDecimals() public
    function testPriceDifference_ExtremeRatios() public
}
```

### Integration Tests - Rebalancing

```solidity
contract FPMMRebalanceIntegrationTest {
    // Direction determination
    function testRebalance_Expansion_PoolAboveOracle() public
    function testRebalance_Contraction_PoolBelowOracle() public

    // Threshold enforcement
    function testRebalance_RevertIf_BelowThreshold() public
    function testRebalance_Success_AtThreshold() public
    function testRebalance_Success_AboveThreshold() public

    // Invariant checks
    function testRebalance_PriceDifferenceImproves() public
    function testRebalance_DirectionFlip_WithinIncentive() public
    function testRebalance_DirectionFlip_ExceedsIncentive_Reverts() public
    function testRebalance_ValueNotDecreased() public

    // CDP Integration
    function testRebalance_Expansion_StabilityPool() public
    function testRebalance_Contraction_Redemption() public
    function testRebalance_Clamping_InsufficientSP() public
    function testRebalance_MaxIterations_Enforced() public
}
```

### Fuzz Tests - Economic Exploits

```solidity
contract FPMMFuzzTest {
    /// @notice Test rebalance with random valid parameters
    function testFuzz_Rebalance_ValidParams(
        uint256 reserve0,
        uint256 reserve1,
        uint256 oracleNum,
        uint256 oracleDen
    ) public {
        // Bound inputs to valid ranges
        reserve0 = bound(reserve0, 1000e18, 1000000e18);
        reserve1 = bound(reserve1, 1000e6, 1000000e6);
        // ... assertions
    }

    /// @notice Test redemption fee with random debt amounts
    function testFuzz_RedemptionFee_NoExploit(
        uint256 debtToRedeem
    ) public {
        // Verify fee always <= incentive
    }

    /// @notice Test direction flip boundary
    function testFuzz_DirectionFlip_Boundary(
        uint256 initialDiff,
        uint256 incentive
    ) public {
        // Verify flip logic correct
    }
}
```

### Invariant Tests - Property-Based

```solidity
contract FPMMInvariantTest {
    // Properties that must ALWAYS hold

    function invariant_ReservesNonZero() public {
        assert(fpmm.reserve0() > 0);
        assert(fpmm.reserve1() > 0);
    }

    function invariant_PriceDifferenceDecreases() public {
        // After any rebalance
        assert(newPriceDiff < oldPriceDiff);
    }

    function invariant_ReserveValueNotDecreased() public {
        // Accounting for incentive
        assert(newValue >= oldValue * (1 - incentive));
    }

    function invariant_ThresholdRespected() public {
        // Rebalance only if drift >= threshold
        if (rebalanceOccurred) {
            assert(drift >= threshold);
        }
    }
}
```

### Scenario Tests - Attack Vectors

```solidity
contract FPMMAttackTest {
    function testAttack_ThresholdManipulation() public
    function testAttack_MEVFrontRun() public
    function testAttack_RedemptionFeeExploit() public
    function testAttack_StabilityPoolDepletion() public
    function testAttack_DirectionFlipExploit() public
    function testAttack_OracleManipulation() public
}
```

---

## ChainSecurity Fixes Verification Checklist

### mento-core Fixes

- [ ] **5.1** - Incorrect Redemption Fee Formula
  - File: `CDPLiquidityStrategy.sol`
  - Verify: New formula prevents manipulation
  - Test: Fuzz test with random debt amounts
  - Check: Fee never exceeds expected maximum

- [ ] **5.2** - MarketHoursBreaker Inaccuracy
  - File: `MarketHoursBreaker.sol`
  - Verify: Time zone handling correct
  - Test: DST transitions, midnight edge cases
  - Check: Market hours properly enforced

- [ ] **5.3** - Rebalance Max Iterations
  - File: `CDPLiquidityStrategy.sol`
  - Verify: maxIterations enforced in redemptions
  - Test: What happens if more iterations needed?
  - Check: Partial redemptions handled correctly

- [ ] **5.4** - Redemption Fee Rounding
  - File: `CDPLiquidityStrategy.sol`
  - Verify: Rounding direction safe
  - Test: Boundary values, minimum fees
  - Check: No precision loss exploitation

- [ ] **5.11** - TradingLimits Rounding
  - File: `TradingLimitsV2.sol`
  - Verify: Limit checks use correct rounding
  - Test: Boundary conditions
  - Check: Cannot bypass limits via rounding

- [ ] **6.3** - ERC20Permit Initialization
  - File: `StableTokenV3.sol`
  - Verify: EIP-2612 correctly implemented
  - Test: Permit signature validation
  - Check: No signature replay attacks

- [ ] **6.9** - StableTokenV3 EIP712 Version
  - File: `StableTokenV3.sol`
  - Verify: Version updated on initializeV3
  - Test: Domain separator changes
  - Check: Old signatures don't validate

### bold Fixes

- [ ] **5.1** - Batch Manager Deletion
  - File: `BorrowerOperations.sol`, `TroveManager.sol`
  - Verify: Batch manager deleted in kickFromBatch
  - Test: Verify deletion in both contracts
  - Check: No orphaned references

- [ ] **5.2** - StabilityPool Interface
  - File: `IStabilityPool.sol`
  - Verify: Interface matches implementation
  - Test: Function signatures correct
  - Check: No ABI mismatches

- [ ] **5.3** - Shutdown Rebalances
  - File: `StabilityPool.sol`
  - Verify: Swaps blocked during shutdown
  - Test: Rebalance during shutdown reverts
  - Check: Race conditions handled

- [ ] **5.5** - Collateral Swap Interest Accrual
  - File: `StabilityPool.sol`
  - Verify: Interest accrues before swap
  - Test: Timing of accrual
  - Check: No interest loss

- [ ] **6.1** - SystemParams Checks
  - File: `SystemParams.sol`
  - Verify: All parameters validated
  - Test: Invalid parameter values revert
  - Check: No missing validations

---

## Code Review Focus Areas

### 1. Mathematical Operations (CRITICAL)

**Review every:**
- Multiplication that could overflow
- Division that could lose precision
- Cross-product calculation
- Percentage/basis point calculation
- Decimal scaling operation

**Verify:**
- Operations in correct order (multiply before divide)
- Intermediate values don't overflow
- Rounding direction favors protocol
- Zero division impossible

### 2. State Changes (CRITICAL)

**Check pattern:**
```solidity
// ✓ CORRECT
function foo() external {
    // 1. Checks
    require(condition);

    // 2. Effects
    state = newState;

    // 3. Interactions
    externalCall();
}

// ✗ WRONG
function foo() external {
    // Interaction before effect!
    state = newState;      // Written before call
    externalCall();         // What if this calls back?
}
```

**Verify in:**
- `LiquidityStrategy.rebalance()` line 112
- `FPMM.rebalance()` state updates
- All callback handlers

### 3. Access Control (HIGH)

**Verify:**
- Only approved strategies can rebalance
- Strategy approval/revocation secure
- Owner functions properly protected
- No missing access checks

**Test:**
- Unauthorized rebalance attempts
- Strategy approval by non-owner
- Parameter changes by non-owner

### 4. Reentrancy (HIGH)

**Check:**
- All external calls have `nonReentrant`
- State changes before external calls
- No cross-function reentrancy
- Callback validation correct

**Test:**
- Direct reentrancy attempts
- Cross-contract reentrancy
- Malicious token callbacks

### 5. Oracle Dependencies (MEDIUM)

**Verify:**
- Stale price handling
- Oracle failure modes
- Circuit breaker functionality
- Fallback mechanisms

**Test:**
- Stale oracle scenarios
- Oracle returns zero
- Oracle reverting
- Extreme price changes

---

## Automated Tools Checklist

### Static Analysis
- [ ] Slither (all HIGH/MEDIUM issues resolved)
- [ ] Mythril (symbolic execution)
- [ ] Echidna (property-based fuzzing)

### Coverage
- [ ] Line coverage > 95%
- [ ] Branch coverage > 90%
- [ ] All critical paths tested

### Formal Verification
- [ ] Price calculation correctness
- [ ] Invariant preservation
- [ ] Rebalance safety properties

---

## Final Verification

Before deployment, verify:

1. [ ] All ChainSecurity issues fixed and tested
2. [ ] No new high/critical issues introduced
3. [ ] Economic parameters reasonable (fees, thresholds, incentives)
4. [ ] Oracle configuration correct and secure
5. [ ] Emergency pause/shutdown mechanisms work
6. [ ] Upgrade path secure (if using proxies)
7. [ ] Multisig controls on critical functions
8. [ ] Timelocks on parameter changes
9. [ ] Circuit breakers properly configured
10. [ ] Monitoring and alerting in place

---

*This guide should be used in conjunction with the full threat model report.*
*Focus on the CRITICAL and HIGH priority items first.*
