# 🔴 Read-Only Reentrancy in FPMM.sol - Complete Analysis

## 🎯 Executive Summary

**Finding:** FPMM.sol swap() function has a Read-Only Reentrancy window where external contracts can read stale reserves.

**Location:** `mento-core/contracts/swap/FPMM.sol` lines 403-452

**Severity:** MEDIUM to CRITICAL (depends on integration exploitability)

**Status:** ✅ Vulnerability window CONFIRMED, exploitability needs further research

---

## 🔬 Technical Analysis

### The Vulnerability Window

**File:** `mento-core/contracts/swap/FPMM.sol`

**Function:** `swap()` (lines 403-452)

**Execution Order:**

```solidity
function swap(uint256 amount0Out, uint256 amount1Out, address to, bytes calldata data)
    external nonReentrant {  // ← Line 403

    FPMMStorage storage $ = _getFPMMStorage();

    // Validation checks (lines 406-408)
    if (amount0Out == 0 && amount1Out == 0) revert InsufficientOutputAmount();
    if (amount0Out >= $.reserve0 || amount1Out >= $.reserve1) revert InsufficientLiquidity();
    if (to == $.token0 || to == $.token1) revert InvalidToAddress();

    // Read oracle price (line 417)
    (swapData.rateNumerator, swapData.rateDenominator) = _getRateFeed();

    // ⚠️ STEP 1: Transfer tokens OUT (lines 425-426)
    if (amount0Out > 0) IERC20($.token0).safeTransfer(to, amount0Out);
    if (amount1Out > 0) IERC20($.token1).safeTransfer(to, amount1Out);

    // 🔥 STEP 2: EXTERNAL HOOK CALLBACK (line 428)
    // ═══════════════════════════════════════════════════════════
    // REENTRANCY WINDOW STARTS HERE!
    // ═══════════════════════════════════════════════════════════
    if (data.length > 0) IFPMMCallee(to).hook(msg.sender, amount0Out, amount1Out, data);
    //                     ↑
    //                     External contract execution
    //                     Reserves are STILL STALE!
    //                     $.reserve0 and $.reserve1 NOT updated yet!
    // ═══════════════════════════════════════════════════════════

    // Read current balances (lines 430-431)
    swapData.balance0 = IERC20($.token0).balanceOf(address(this));
    swapData.balance1 = IERC20($.token1).balanceOf(address(this));

    // Calculate amounts in (lines 433-438)
    swapData.amount0In = swapData.balance0 > $.reserve0 - amount0Out
        ? swapData.balance0 - ($.reserve0 - amount0Out)
        : 0;
    swapData.amount1In = swapData.balance1 > $.reserve1 - amount1Out
        ? swapData.balance1 - ($.reserve1 - amount1Out)
        : 0;

    // More validation and fee transfers (lines 440-445)
    if (swapData.amount0In == 0 && swapData.amount1In == 0) revert InsufficientInputAmount();
    _transferProtocolFee(swapData.amount0In, swapData.amount1In);
    _applyTradingLimits($.token0, swapData.amount0In, swapData.amount0Out);
    _applyTradingLimits($.token1, swapData.amount1In, swapData.amount1Out);

    // 🟢 STEP 3: FINALLY update reserves (line 447)
    // ═══════════════════════════════════════════════════════════
    // REENTRANCY WINDOW ENDS HERE!
    // ═══════════════════════════════════════════════════════════
    _update();  // ← Reserves updated here, too late!

    _swapCheck(swapData);

    emit Swap(msg.sender, swapData.amount0In, swapData.amount1In, amount0Out, amount1Out, to);
}
```

---

## 🔍 What Can Be Read During Reentrancy?

### 1. getReserves() - Line 140

```solidity
function getReserves()
    public view
    returns (uint256 _reserve0, uint256 _reserve1, uint256 _blockTimestampLast)
{
    FPMMStorage storage $ = _getFPMMStorage();

    _reserve0 = $.reserve0;  // ← STALE during reentrancy!
    _reserve1 = $.reserve1;  // ← STALE during reentrancy!
    _blockTimestampLast = $.blockTimestampLast;
}
```

**During hook callback (line 428):**
- Tokens already transferred OUT
- But reserves still show OLD amounts
- External contracts calling `getReserves()` get **STALE DATA**

### 2. _update() - Line 671

```solidity
function _update() private {
    FPMMStorage storage $ = _getFPMMStorage();

    $.reserve0 = IERC20($.token0).balanceOf(address(this));
    $.reserve1 = IERC20($.token1).balanceOf(address(this));
    $.blockTimestampLast = block.timestamp;

    emit UpdateReserves($.reserve0, $.reserve1, $.blockTimestampLast);
}
```

**This is ONLY called at line 447** - AFTER the hook callback!

---

## 🛡️ Protection: nonReentrant Modifier

**Good News:** FPMM.swap() has `nonReentrant` modifier (line 403)

**What it prevents:**
```solidity
// ❌ BLOCKED: Direct reentrancy into FPMM
function hook(address sender, uint256 amount0, uint256 amount1, bytes calldata data) external {
    // Trying to call swap() again → REVERTS
    IFPMM(msg.sender).swap(...);  // ← nonReentrant will block this
}
```

**What it DOES NOT prevent:**
```solidity
// ✅ ALLOWED: Read-only reentrancy
function hook(address sender, uint256 amount0, uint256 amount1, bytes calldata data) external {
    // Reading stale reserves → WORKS (but dangerous!)
    (uint256 reserve0, uint256 reserve1, ) = IFPMM(msg.sender).getReserves();

    // External contracts can make decisions based on STALE data
    externalContract.doSomething(reserve0, reserve1);  // ← Exploitable?
}
```

---

## 🎯 Attack Scenarios

### Scenario 1: Malicious Hook Reading Stale Reserves

**Attack Flow:**
```
1. Attacker deploys MaliciousContract implementing IFPMMCallee
2. User calls FPMM.swap() with MaliciousContract as 'to' address
3. FPMM transfers tokens OUT (lines 425-426)
   ├─ Tokens leave FPMM
   ├─ Real balance: reserve0 - amount0Out
   └─ But $.reserve0 still shows OLD value
4. FPMM calls MaliciousContract.hook() (line 428)
5. Inside hook():
   ├─ MaliciousContract calls FPMM.getReserves()
   ├─ Gets STALE reserves (old values)
   ├─ Calls external integration that depends on reserves
   └─ External contract makes wrong decisions
6. hook() returns
7. FPMM finally calls _update() (line 447)
8. Reserves updated (too late!)
```

**Example Malicious Hook:**
```solidity
contract MaliciousHook is IFPMMCallee {
    function hook(
        address sender,
        uint256 amount0,
        uint256 amount1,
        bytes calldata data
    ) external override {
        IFPMM pool = IFPMM(msg.sender);

        // Read STALE reserves
        (uint256 reserve0, uint256 reserve1, ) = pool.getReserves();

        // Real reserves are LOWER because tokens already transferred OUT
        // But getReserves() returns OLD (higher) values

        // Exploit: Call external contract that uses these reserves
        // Example 1: Oracle manipulation
        // Example 2: Collateral ratio manipulation
        // Example 3: Liquidity calculation manipulation

        vulnerableContract.exploit(reserve0, reserve1);
    }
}
```

### Scenario 2: Cross-Contract State Inconsistency

**Hypothesis:** If external contracts in Mento ecosystem:
1. Call FPMM.getReserves()
2. Make financial decisions based on reserves
3. Have state-changing functions callable during reentrancy

**Then:** Attacker can manipulate state by causing decisions based on stale data

---

## 🔍 Integration Point Analysis

### 1. Router.sol

**Uses getReserves() at:**
- Line 81: `getReserves()` wrapper function
- Line 143: `getLiquidityAmounts()` calculation
- Line 165: `_addLiquidity()` validation
- Line 301: `_zapInLiquidity()` reserve check

**Question:** Can these be called during hook?

**Analysis:**
```solidity
// Router._addLiquidity() - Line 150
function _addLiquidity(...) internal view returns (...) {
    // internal function - not externally callable
}

// Router.getReserves() - Line 74
function getReserves(...) external view returns (...) {
    // External view function - CAN be called during hook!
    (uint256 reserve0, uint256 reserve1, ) = IRPool(poolFor(...)).getReserves();
    return sorted reserves;
}
```

**Verdict:** Router.getReserves() is CALLABLE during hook but returns stale data. However, it's a view function so can't cause state changes directly.

### 2. CDPLiquidityStrategy.sol

**Analysis:** ✅ Does NOT call getReserves()

**Evidence:**
```bash
grep -n "getReserves\|reserve0\|reserve1" CDPLiquidityStrategy.sol
# Result: No matches
```

**Verdict:** NOT vulnerable (doesn't read FPMM reserves)

### 3. ReserveV2.sol

**Analysis:** ✅ Does NOT interact with FPMM

**Evidence:** ReserveV2 manages collateral/stable assets but doesn't read FPMM state

**Verdict:** NOT vulnerable

### 4. External Integrations (Unknown)

**Key Question:** Are there external contracts that:
- ✅ Can be called during hook callback
- ✅ Call FPMM.getReserves()
- ✅ Make financial decisions based on reserves
- ✅ Have exploitable state changes

**Status:** 🔍 REQUIRES FURTHER RESEARCH

---

## 🎯 Exploitability Assessment

### Current Status: MEDIUM Severity

**Why MEDIUM (not CRITICAL):**
1. ✅ Reentrancy window EXISTS and CONFIRMED
2. ✅ Stale reserve reads POSSIBLE
3. ❌ No EXPLOITABLE integration found YET
4. ❌ Direct fund loss NOT demonstrated

**Could Escalate to CRITICAL if:**
- External oracle reads FPMM reserves during reentrancy
- CDP system makes collateral decisions based on reserves
- Liquidity strategy uses reserves for rebalancing decisions
- ANY external contract with funds at risk depends on reserves

---

## 🔬 Research Priorities

### Priority 1: Oracle Integration (CRITICAL)

**Check:** Does any Mento oracle read FPMM reserves?

**Files to analyze:**
- `contracts/oracles/*.sol`
- Look for: `getReserves()` calls
- Check: Oracle price calculations using reserves

**Exploit scenario:**
```
1. Oracle reads reserves during hook
2. Gets stale (incorrect) reserves
3. Calculates wrong price
4. Other contracts use wrong price
5. Arbitrage or manipulation possible
```

### Priority 2: Rebalance Integration (HIGH)

**Check:** FPMM.rebalance() function

**Analysis needed:**
- Does rebalance() have similar hook callback?
- Can it trigger during swap reentrancy?
- Are there nested reentrancy scenarios?

**Location:** Lines 459-550

### Priority 3: External Integrations (HIGH)

**Search for:**
```bash
# Find all contracts importing IFPMM or IRPool
grep -r "import.*IFPMM\|import.*IRPool" contracts/

# Find all getReserves() calls
grep -r "getReserves()" contracts/

# Check integration contracts
find contracts/ -name "*Integration*.sol"
find contracts/ -name "*Adapter*.sol"
```

### Priority 4: Documentation Review (MEDIUM)

**Check:**
- Mento documentation for listed integrations
- Known external protocols using Mento
- DeFi protocols that might integrate with FPMM
- Lending protocols, aggregators, vaults

---

## 📊 Comparison: Other AMMs

### Uniswap V2

```solidity
function swap(...) external lock {
    // Transfer OUT
    if (amount0Out > 0) _safeTransfer(_token0, to, amount0Out);
    if (amount1Out > 0) _safeTransfer(_token1, to, amount1Out);

    // Callback (if data provided)
    if (data.length > 0) IUniswapV2Callee(to).uniswapV2Call(...);

    // Update reserves
    _update(balance0, balance1, _reserve0, _reserve1);
}
```

**Same pattern!** Uniswap V2 has the exact same issue.

**However:** Uniswap V2 never had major exploits from this because:
1. Most integrations don't call getReserves() in callbacks
2. Oracle integrations use TWAP (time-weighted) not spot reserves
3. Lock modifier prevents direct reentrancy

### Mento FPMM

**Same pattern as Uniswap V2:**
- Transfer → Hook → Update reserves
- nonReentrant (equivalent to lock)
- getReserves() returns stale data during hook

**But Mento has additional complexity:**
- Oracle integration (rateFeed)
- Rebalancing mechanism
- CDP integration (Bold protocol)
- Trading limits
- Protocol fees

**More complexity = More attack surface**

---

## 🎯 Proof of Concept Requirements

To prove this is CRITICAL, need to demonstrate:

### PoC Goal

Show that an attacker can:
1. Deploy malicious contract implementing IFPMMCallee
2. Trigger FPMM.swap() with hook callback
3. During hook, read stale reserves
4. Exploit external integration using stale data
5. Cause financial loss or gain

### PoC Template

```solidity
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "forge-std/Test.sol";
import {IFPMM} from "../interfaces/IFPMM.sol";
import {IFPMMCallee} from "../interfaces/IFPMMCallee.sol";

contract ReadOnlyReentrancyExploit is IFPMMCallee, Test {
    IFPMM public pool;
    address public vulnerableIntegration;

    constructor(address _pool, address _integration) {
        pool = IFPMM(_pool);
        vulnerableIntegration = _integration;
    }

    function executeAttack() external {
        // Trigger swap with hook callback
        pool.swap(
            1000e18,  // amount0Out
            0,        // amount1Out
            address(this),  // to (this contract)
            abi.encode("attack")  // data (triggers hook)
        );
    }

    function hook(
        address sender,
        uint256 amount0,
        uint256 amount1,
        bytes calldata data
    ) external override {
        // Called during swap, BEFORE reserves updated

        // Read STALE reserves
        (uint256 reserve0, uint256 reserve1, ) = pool.getReserves();

        console.log("Stale reserve0:", reserve0);
        console.log("Stale reserve1:", reserve1);

        // Real balances are LOWER
        uint256 realBalance0 = IERC20(pool.token0()).balanceOf(address(pool));
        uint256 realBalance1 = IERC20(pool.token1()).balanceOf(address(pool));

        console.log("Real balance0:", realBalance0);
        console.log("Real balance1:", realBalance1);

        // Exploit: Call vulnerable integration
        // Example: Oracle, CDP, Liquidity Strategy, etc.
        IVulnerableIntegration(vulnerableIntegration).exploit(reserve0, reserve1);

        // Return tokens to complete swap
        // (attacker needs to return tokens for swap to succeed)
    }
}
```

---

## 💡 Fix Recommendations

### Option 1: Update Reserves Before Hook (Recommended)

```solidity
function swap(...) external nonReentrant {
    // ... validation ...

    // Transfer tokens OUT
    if (amount0Out > 0) IERC20($.token0).safeTransfer(to, amount0Out);
    if (amount1Out > 0) IERC20($.token1).safeTransfer(to, amount1Out);

    // ✅ FIX: Update reserves BEFORE hook callback
    swapData.balance0 = IERC20($.token0).balanceOf(address(this));
    swapData.balance1 = IERC20($.token1).balanceOf(address(this));
    $.reserve0 = swapData.balance0;
    $.reserve1 = swapData.balance1;
    $.blockTimestampLast = block.timestamp;

    // Now hook sees FRESH reserves
    if (data.length > 0) IFPMMCallee(to).hook(msg.sender, amount0Out, amount1Out, data);

    // ... rest of function ...
}
```

### Option 2: Reentrancy Guard on getReserves()

```solidity
// Add state variable
bool private _inSwap;

function swap(...) external nonReentrant {
    _inSwap = true;

    // ... swap logic ...

    _inSwap = false;
}

function getReserves() public view returns (...) {
    if (_inSwap) revert CannotReadReservesDuringSwap();

    // ... return reserves ...
}
```

**Trade-off:** Breaks legitimate use cases where integrations need to read reserves during callback

### Option 3: Documentation Warning

```solidity
/// @notice Returns current reserves
/// @dev WARNING: During swap execution (before reserves are updated),
///      this function may return stale values. Do NOT use for
///      financial calculations in callbacks.
function getReserves() public view returns (...) {
    // ... implementation ...
}
```

**Not a fix, just warns developers**

---

## 📊 Summary Table

| Aspect | Status | Severity |
|--------|--------|----------|
| **Reentrancy window EXISTS** | ✅ CONFIRMED | N/A |
| **Stale reserves readable** | ✅ CONFIRMED | N/A |
| **nonReentrant protection** | ✅ EXISTS | Prevents direct reentrancy |
| **Hook callback vulnerable** | ✅ YES | Allows external execution |
| **Router integration** | ⚠️ READS STALE | But view-only, no state changes |
| **CDP integration** | ✅ SAFE | Doesn't read reserves |
| **Reserve integration** | ✅ SAFE | Doesn't interact with FPMM |
| **Oracle integration** | 🔍 UNKNOWN | Requires research |
| **External integrations** | 🔍 UNKNOWN | Requires research |
| **Exploitable scenario** | ❌ NOT FOUND YET | N/A |
| **Current severity** | ⚠️ MEDIUM | Could escalate to CRITICAL |

---

## 🎯 Next Steps

1. **Search for Oracle Integration** ✅ HIGH PRIORITY
   ```bash
   cd mento-core/contracts
   grep -r "getReserves" oracles/
   ```

2. **Analyze FPMM.rebalance()** ✅ HIGH PRIORITY
   - Check if similar vulnerability exists
   - Check if callable during swap reentrancy

3. **Review External Documentation** ✅ MEDIUM PRIORITY
   - Mento docs for known integrations
   - Check if any protocols use FPMM reserves

4. **Write Exploit PoC** ✅ HIGH PRIORITY IF INTEGRATION FOUND
   - Demonstrate fund loss or manipulation
   - Calculate financial impact

5. **Submit to Cantina** ⏰ WAIT FOR RESEARCH RESULTS
   - If exploitable → Submit as CRITICAL
   - If not exploitable → Submit as MEDIUM (Informational)

---

## 🔗 Related Files

- **REENTRANCY_CODE_LOCATIONS.md** - Exact line numbers for all reentrancy vectors
- **ERC777_MENTO_SPECIFIC_EXPLOITABILITY.md** - 7 reentrancy scenarios analysis
- **ERC777_REENTRANCY_POC.sol** - Foundry test proving EVM atomicity
- **ADDRESS_COLLISION_ATTACK_ANALYSIS.md** - Address collision infeasibility proof

---

**Status:** 🔬 RESEARCH IN PROGRESS

**Verdict:** Read-only reentrancy window CONFIRMED, exploitability TBD

**Action:** Continue research on oracle and external integrations

---

*Analysis completed: December 4, 2025*
*Tools: Manual code review, grep analysis, execution flow mapping*
