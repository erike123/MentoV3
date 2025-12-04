# 🔍 Reentrancy Attack Vectors - Exact Code Locations

## 📋 Where to Find Each Attack Vector

---

## 🔴 1. Read-Only Reentrancy (CRITICAL Priority)

### Primary Location: FPMM.sol - swap() function

**File:** `mento-core/contracts/swap/FPMM.sol`

**Critical Section: Lines 403-500**

```solidity
function swap(
    uint256 amount0Out,
    uint256 amount1Out,
    address to,
    bytes calldata data
) external nonReentrant {
    // ... validation ...

    // STEP 1: Transfer tokens OUT (line ~460)
    if (amount0Out > 0) IERC20($.token0).safeTransfer(to, amount0Out);
    if (amount1Out > 0) IERC20($.token1).safeTransfer(to, amount1Out);

    // ⚠️ CRITICAL WINDOW: Tokens sent but reserves NOT updated yet!
    // If 'to' is a contract, it receives tokens
    // External contracts can NOW read getReserves()
    // But reserves still show OLD values!

    // STEP 2: Update reserves (line ~480)
    _update(balance0, balance1, $.reserve0, $.reserve1);

    // ← Reserves FINALLY updated here
}
```

**The Vulnerability:**
```
Line 460: Tokens transferred OUT
           ↓
       [REENTRANCY WINDOW]
           ↓
       External contracts can call:
       - FPMM.getReserves() → STALE!
       - FPMM.reserve0() → STALE!
       - FPMM.reserve1() → STALE!
           ↓
Line 480: Reserves updated (too late!)
```

### Check These Functions:

**1. getReserves() - Line ~330**
```solidity
function getReserves()
    public view
    returns (uint256 _reserve0, uint256 _reserve1, uint256 _blockTimestampLast)
{
    FPMMStorage storage $ = _getFPMMStorage();
    _reserve0 = $.reserve0;  // ← These are stale during reentrancy!
    _reserve1 = $.reserve1;
    _blockTimestampLast = $.blockTimestampLast;
}
```

**2. _update() - Line ~650**
```solidity
function _update(uint256 balance0, uint256 balance1, uint256 reserve0_, uint256 reserve1_)
    private
{
    // This is called AFTER transfers
    // Check: Is this called IMMEDIATELY after transfer or later?
}
```

### Integration Point: CDPLiquidityStrategy

**File:** `mento-core/contracts/liquidityStrategies/CDPLiquidityStrategy.sol`

**Search for:**
```solidity
// Any calls to:
pool.getReserves()
pool.reserve0()
pool.reserve1()

// These might read stale data during reentrancy!
```

**Test Command:**
```bash
cd "C:\Users\Erik\Desktop\MentoV3 audit\mento-core"
grep -n "getReserves\|reserve0\|reserve1" contracts/liquidityStrategies/CDPLiquidityStrategy.sol
```

---

## 🔴 2. Oracle Manipulation (HIGH Priority)

### Primary Location: FPMM.sol - _getRateFeed() usage

**File:** `mento-core/contracts/swap/FPMM.sol`

**Critical Section: Lines 417-423 (in swap function)**

```solidity
function swap(...) external nonReentrant {
    // ...

    // LINE 417-418: Oracle read happens HERE
    (swapData.rateNumerator, swapData.rateDenominator) = _getRateFeed();

    // ⚠️ CRITICAL: When is this called relative to state changes?
    // Can reentrancy cause multiple swaps before oracle updates?

    swapData.initialReserveValue = _totalValueInToken1Scaled(
        $.reserve0,
        $.reserve1,
        swapData.rateNumerator,
        swapData.rateDenominator
    );
    // ...
}
```

### Check _getRateFeed() Implementation:

**Line ~630-640**
```solidity
function _getRateFeed()
    internal view
    returns (uint256 numerator, uint256 denominator)
{
    FPMMStorage storage $ = _getFPMMStorage();

    // Check: Does this read LIVE oracle or cached?
    (numerator, denominator) = IOracleAdapter($.oracleAdapter).getRate(
        $.referenceRateFeedID
    );

    // ⚠️ If oracle updates are not atomic with swaps → EXPLOIT!
}
```

### Oracle Adapter Integration:

**File:** `mento-core/contracts/oracles/*.sol`

**Search for:**
```bash
grep -rn "getRate" contracts/oracles/
# Check: How often does oracle update?
# Can stale price be exploited?
```

**Key Questions:**
1. Is oracle read cached or live?
2. Can reentrancy trigger swap before oracle updates?
3. Is there a time window for price manipulation?

---

## 🔴 3. CDP Interaction (HIGH Priority)

### Primary Location: CDPLiquidityStrategy.sol

**File:** `mento-core/contracts/liquidityStrategies/CDPLiquidityStrategy.sol`

**Full file analysis needed** - Read entire file

**Key Functions to Check:**

```solidity
// 1. Deposit function
function deposit(address token, uint256 amount) external {
    // Does this interact with FPMM?
    // Can reentrancy affect collateral calculations?
}

// 2. Withdraw function
function withdraw(address token, uint256 amount) external {
    // Check collateral ratio calculations
    // Can reentrancy manipulate ratio?
}

// 3. Any FPMM interactions
// Search for: pool.swap(), pool.getReserves(), pool.mint()
```

**Test Command:**
```bash
cd "C:\Users\Erik\Desktop\MentoV3 audit\mento-core"

# Find all FPMM interactions
grep -n "IFPMM\|IRPool\|pool\." contracts/liquidityStrategies/CDPLiquidityStrategy.sol

# Find collateral calculations
grep -n "collateral\|ratio" contracts/liquidityStrategies/CDPLiquidityStrategy.sol
```

### Bold CDP Integration:

**File:** `bold/contracts/src/BorrowerOperations.sol`

**Key Functions:**
```solidity
// Check if any function interacts with Mento FPMM
// Search for external calls to FPMM
grep -rn "swap\|addLiquidity\|removeLiquidity" contracts/src/
```

---

## 🟡 4. Rebalance Timing (MEDIUM Priority)

### Primary Location: FPMM.sol - _rebalanceCheck()

**File:** `mento-core/contracts/swap/FPMM.sol`

**Critical Section: Lines 767-795**

```solidity
function _rebalanceCheck(SwapData memory swapData)
    private view
    returns (uint256 newPriceDifference)
{
    // LINE 744-758: Price calculation
    (
        uint256 newReserveValue,
        bool reservePriceAboveOraclePrice
    ) = _calculateNewReserveValue(...);

    // LINE 760-770: Price difference calculation
    newPriceDifference = reservePriceAboveOraclePrice
        ? ((newReserveValue - swapData.oraclePrice) * BASIS_POINTS_DENOMINATOR) / swapData.oraclePrice
        : ((swapData.oraclePrice - newReserveValue) * BASIS_POINTS_DENOMINATOR) / swapData.oraclePrice;

    // LINE 784: Check if price improved
    if (newPriceDifference >= swapData.initialPriceDifference)
        revert PriceDifferenceNotImproved();

    // LINE 788-791: Direction flip check (Finding #1!)
    if (
        reservePriceAboveOraclePrice != swapData.reservePriceAboveOraclePrice &&
        newPriceDifference > (swapData.initialPriceDifference * $.rebalanceIncentive) / BASIS_POINTS_DENOMINATOR
    ) revert PriceDifferenceMovedInWrongDirection();
}
```

**The Vulnerability:**
```
During reentrancy:
1. First swap() calculates rebalance state
2. Reentrant swap() calculates DIFFERENT rebalance state
3. State is inconsistent
4. Fee calculations wrong
5. Can bypass rebalance fees
```

**Check in swap():** Lines 430-445
```solidity
function swap(...) external nonReentrant {
    // ...

    // Rebalance check happens HERE
    uint256 newPriceDifference = _rebalanceCheck(swapData);

    // ⚠️ Can reentrancy call swap() again before this completes?
    // Would create nested rebalance checks with inconsistent state
}
```

**Combo Attack:**
- Combine with Finding #1 (Direction Flip)
- Use reentrancy to bypass rebalance fees
- Increase profitability of direction flip attack

---

## 🟡 5. Reserve Ratio (MEDIUM Priority)

### Primary Location: ReserveV2.sol

**File:** `mento-core/contracts/swap/ReserveV2.sol`

**Key Functions to Check:**

```solidity
// 1. Reserve ratio calculation (search for "ratio")
function getReserveRatio() external view returns (uint256) {
    // How is this calculated?
    // Can reentrancy affect the calculation?
}

// 2. Collateral asset operations
function addCollateralAsset(...) external {
    // Check state updates
}

function transferCollateralAsset(...) external {
    // Can reentrancy manipulate transfers?
}
```

**Test Commands:**
```bash
cd "C:\Users\Erik\Desktop\MentoV3 audit\mento-core"

# Find reserve ratio calculations
grep -n "ratio\|reserve" contracts/swap/ReserveV2.sol | head -50

# Find external calls
grep -n "external\|public" contracts/swap/ReserveV2.sol
```

### Integration with FPMM:

**Check FPMM mint():** Line 343-365
```solidity
function mint(address to) external nonReentrant returns (uint256 liquidity) {
    // ...

    // LINE 358: LP token calculation
    liquidity = Math.min(
        (amount0 * totalSupply_) / $.reserve0,
        (amount1 * totalSupply_) / $.reserve1
    );

    // ⚠️ Can reentrancy affect reserves before this calculation?
    // Would lead to wrong LP token amount
}
```

---

## 🟢 6. Trading Limits (LOW Priority)

### Primary Location: TradingLimitsV2.sol

**File:** `mento-core/contracts/libraries/TradingLimitsV2.sol`

**Key Functions:**

```solidity
// Update function (search for "update")
function update(
    State memory self,
    uint256 amount
) internal {
    // When is limit updated?
    // Before or after transfer?
    // Can reentrancy bypass limit?
}
```

**Test Commands:**
```bash
cd "C:\Users\Erik\Desktop\MentoV3 audit\mento-core"

# Find update logic
grep -n "update\|limit" contracts/libraries/TradingLimitsV2.sol

# Find where it's used
grep -rn "TradingLimitsV2" contracts/
```

---

## 🟢 7. Fee Timing (LOW Priority - Generic)

### Location: FPMM.sol - Fee calculations

**Lines to check:**
```solidity
// Search for fee calculations in swap()
// Usually around line 450-470

// Check when fees are calculated vs transferred
```

**Test Command:**
```bash
grep -n "fee\|Fee" contracts/swap/FPMM.sol
```

---

## 🎯 Quick Test Script

```bash
#!/bin/bash
# Save as: check_reentrancy_vectors.sh

cd "C:\Users\Erik\Desktop\MentoV3 audit\mento-core"

echo "=== 1. Read-Only Reentrancy Locations ==="
grep -n "getReserves\|_update" contracts/swap/FPMM.sol | head -20

echo ""
echo "=== 2. Oracle Manipulation Locations ==="
grep -n "_getRateFeed\|rateNumerator" contracts/swap/FPMM.sol | head -20

echo ""
echo "=== 3. CDP Integration Points ==="
grep -rn "IFPMM\|IRPool" contracts/liquidityStrategies/ | head -20

echo ""
echo "=== 4. Rebalance Logic ==="
grep -n "_rebalanceCheck" contracts/swap/FPMM.sol

echo ""
echo "=== 5. Reserve Ratio ==="
grep -n "ratio" contracts/swap/ReserveV2.sol | head -20

echo ""
echo "=== 6. Trading Limits ==="
grep -n "update" contracts/libraries/TradingLimitsV2.sol | head -20
```

---

## 📊 Priority Reading Order

### Day 1 Morning (4 hours):

**1. FPMM.sol - swap() function** (2 hours)
```
File: contracts/swap/FPMM.sol
Lines: 403-500
Focus: Token transfer → Reserve update timing
```

**2. FPMM.sol - getReserves() & _update()** (1 hour)
```
Lines: 330-340 (getReserves)
Lines: 650-670 (_update)
Focus: When are reserves actually updated?
```

**3. CDPLiquidityStrategy.sol** (1 hour)
```
File: contracts/liquidityStrategies/CDPLiquidityStrategy.sol
Full file read
Focus: Any FPMM interactions
```

### Day 1 Afternoon (4 hours):

**4. Write Read-Only Reentrancy PoC** (4 hours)
```solidity
Test if external contracts can read stale reserves
```

### Day 2 (if needed):

**5. Oracle manipulation testing** (2 hours)
**6. Rebalance timing testing** (2 hours)

---

## 🔍 Visual Code Map

```
FPMM.sol (Main target)
├── swap() [403-500]
│   ├── Transfer tokens [~460]
│   ├── ← REENTRANCY WINDOW
│   └── _update() [~480]
│
├── getReserves() [~330]
│   └── Returns $.reserve0, $.reserve1 (stale during reentrancy)
│
├── _getRateFeed() [~630]
│   └── Reads oracle (timing critical)
│
├── _rebalanceCheck() [767-795]
│   └── Fee calculations
│
└── mint() [343-365]
    └── LP token calculation

CDPLiquidityStrategy.sol
├── deposit()
│   └── Calls to FPMM? (check)
├── withdraw()
│   └── Reads reserves? (check)
└── Any pool interactions

ReserveV2.sol
├── getReserveRatio()
│   └── Calculation timing
└── Collateral operations
```

---

## 🎯 Success Criteria

For each scenario, you need:

✅ **Exact line numbers** where vulnerability exists
✅ **Execution flow diagram** showing reentrancy window
✅ **Working PoC** demonstrating exploit
✅ **Profit calculation** showing financial impact

---

**Start with FPMM.sol lines 403-500. Map EXACT execution order of swap() function! 🎯**
