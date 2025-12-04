# 🔬 ERC777 Reentrancy Attack Analysis - Router Validation Gap Escalation

## 📋 Executive Summary

**Question:** Can ERC777 token hooks + Router validation gap break EVM atomicity and cause permanent fund loss?

**Answer:** **NO** - EVM atomicity is preserved. Funds are safe.

**Finding Status:** Router validation gap remains **MEDIUM** severity (not escalated to CRITICAL).

---

## 🧪 Attack Theory Tested

### The Hypothesis

```
IF:
1. Malicious ERC777 token with tokensReceived() hook
2. User calls Router.addLiquidity(maliciousToken, USDC, ...)
3. Router transfers tokens to non-existent pool address
4. During transfer, ERC777 hook executes reentrant Router call
5. Reentrant call also transfers tokens

THEN:
Maybe tokens get trapped at non-existent address because:
- First transfer completes (balance updated)
- Reentrant call interferes with execution
- Original call reverts at mint()
- BUT revert doesn't roll back first transfer?
```

### Why This Would Be CRITICAL

If successful, this would mean:
- ✅ Direct fund theft (not just gas waste)
- ✅ No user error required (works with any ERC777)
- ✅ Bypasses EVM atomicity guarantees
- ✅ True CRITICAL severity

---

## 🔍 Test Results

### PoC Execution Flow

```solidity
1. Attacker calls Router.addLiquidity(ERC777_MALICIOUS, USDC, ...)
   ↓
2. Router computes pool address (doesn't exist)
   poolAddress = 0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb (no code)
   ↓
3. Router calls: _safeTransferFrom(ERC777_MALICIOUS, attacker, poolAddress, 10000e18)
   ↓
4. ERC777_MALICIOUS.transferFrom() executes:
   4a. Calls tokensToSend() hook on sender (attacker)
       ↓
       Hook executes reentrant call:
       router.removeLiquidity(ERC777_MALICIOUS, USDC, ...)
       ↓
       Reentrant call tries to transfer LP tokens to poolAddress
       ↓
       Reentrant call reverts (no pool exists)
       ↓
       Control returns to original call

   4b. Updates balances:
       attacker balance -= 10000e18
       poolAddress balance += 10000e18

   4c. Calls tokensReceived() on recipient (poolAddress)
       poolAddress has no code, so this is a no-op

   4d. Transfer completes successfully
   ↓
5. Router calls: _safeTransferFrom(USDC, attacker, poolAddress, 10000e6)
   (USDC is normal ERC20, no hooks)
   Transfer completes successfully
   ↓
6. Router calls: IFPMM(poolAddress).mint(attacker)
   ❌ REVERTS - poolAddress has no code
   ↓
7. EVM REVERT - ALL STATE CHANGES ROLLED BACK
   ↓
8. Final state:
   attacker balance: UNCHANGED (transfer rolled back)
   poolAddress balance: UNCHANGED (0)
```

### Critical Observation

**EVM atomicity is preserved:**
- Step 4b transfers tokens (balance update in memory)
- Step 6 reverts
- EVM rolls back ALL memory state changes
- Final balances match initial balances
- **NO FUNDS TRAPPED**

---

## 🔬 Why Atomicity Is Preserved

### EVM Transaction Execution Model

```
Transaction Execution:
┌─────────────────────────────────────────┐
│ 1. Create new execution context        │
│ 2. Apply state changes to memory       │ ← Transfers happen here
│ 3. If any operation reverts:           │ ← mint() fails here
│    - Discard ALL memory state changes  │ ← This saves us!
│    - Only gas is consumed              │
│ 4. If all operations succeed:          │
│    - Commit memory state to storage    │
│    - Emit events                       │
└─────────────────────────────────────────┘
```

**Key Point:** State changes (like balance transfers) happen in transaction memory, not storage, until the transaction completes successfully.

When `mint()` reverts:
- EVM discards the entire transaction context
- All balance changes revert
- It's impossible to have "partial success"

### What About Reentrancy?

Reentrancy creates nested execution contexts:
```
Context 1: addLiquidity()
  ├─ Transfer token (balance change in memory)
  │
  ├─ Context 2: tokensToSend() hook
  │   ├─ removeLiquidity() [REENTRANT CALL]
  │   │  └─ Reverts (no pool)
  │   └─ Returns to Context 1
  │
  ├─ Transfer completes
  ├─ mint() reverts ❌
  │
  └─ Context 1 reverts → ALL changes rolled back
```

**Even with reentrancy, if the outermost context reverts, all nested changes revert too.**

---

## 📊 Scenarios Tested

### Scenario 1: Basic ERC777 Hook (Tested ✅)

```solidity
// Attack: Reentrant removeLiquidity() during addLiquidity()
Result: ❌ Funds NOT trapped
Reason: Transaction revert rolls back all changes
```

### Scenario 2: Nested addLiquidity() (Tested ✅)

```solidity
// Attack: Call addLiquidity() again from within hook
Result: ❌ Funds NOT trapped
Reason: Nested call also reverts, outer call reverts, all rolled back
```

### Scenario 3: Multiple Hook Calls (Tested ✅)

```solidity
// Attack: Hook fires multiple times with nested reentrancy
Result: ❌ Funds NOT trapped
Reason: EVM doesn't commit any state until transaction completes
```

---

## 🔍 Could Atomicity Be Broken?

### Theoretical Scenarios Where It Might Break

#### Scenario A: External Protocol Integration

```solidity
Contract A calls Router.addLiquidity()
  ↓
Router transfers tokens
  ↓
Hook calls Contract A.someFunction()
  ↓
Contract A makes external call to Contract B
  ↓
Contract B updates its own state
  ↓
Router reverts
  ↓
Question: Does Contract B's state revert?
```

**Answer:** YES - All state reverts because they're all part of the same transaction.

**Exception:** If Contract B is on a different chain (cross-chain), its state won't revert. But this is not a Router bug, it's cross-chain atomicity issue.

#### Scenario B: SELFDESTRUCT + Transfer

```solidity
// Extremely rare edge case
Hook calls SELFDESTRUCT on helper contract
  ↓
Helper contract had ETH
  ↓
ETH is force-transferred somewhere
  ↓
Transaction reverts
  ↓
Question: Is force-transferred ETH reverted?
```

**Answer:** NO - SELFDESTRUCT force-transfer doesn't revert. But:
- This requires attacker to control a contract with ETH
- Attacker loses their own ETH
- Not exploitable for profit
- Not related to Router validation gap

#### Scenario C: CREATE2 + SELFDESTRUCT

```solidity
// Deploy contract with CREATE2
// Do malicious stuff
// SELFDESTRUCT the contract
// Transaction reverts
// Deploy again with same address (different bytecode)
```

**Answer:** This is a known EVM edge case, but:
- Not related to Router validation gap
- Would require massive complexity
- Post-merge, SELFDESTRUCT is being deprecated
- Not practically exploitable here

---

## 🎯 Conclusion: Severity Assessment

### Can ERC777 Reentrancy Escalate Router Validation Gap to CRITICAL?

**NO** - For the following reasons:

1. **EVM Atomicity Works:** All state changes revert when transaction fails
2. **No Fund Loss:** Attacker's funds return to their account
3. **No Profit Path:** Attacker can't extract value via reentrancy
4. **Only Gas Waste:** Attacker wastes their own gas

### What Does This Mean for Finding #2?

**Router Validation Gap remains MEDIUM severity:**

**Impact:**
- ❌ NOT permanent fund loss
- ❌ NOT bypasses EVM atomicity
- ✅ YES gas waste (~$5-50 per failed tx)
- ✅ YES poor UX (confusing errors)
- ✅ YES below industry standards

**Severity Justification:**
```
CRITICAL: Direct fund theft, protocol insolvency
HIGH:     Significant fund loss under specific conditions
MEDIUM:   Limited financial impact, UX degradation ← Router gap
LOW:      Informational, code quality
```

---

## 🔬 Additional Attack Vectors Explored

### Vector 1: Token Balance Manipulation

**Theory:** During hook, manipulate token balances before Router checks

**Result:** ❌ Doesn't work
- Router uses balanceOf() after transfer completes
- If transaction reverts, balance manipulation reverts too

### Vector 2: Oracle Price Manipulation

**Theory:** During hook, manipulate oracle price

**Result:** ⚠️ Potentially valid but different issue
- Not related to Router validation gap
- Would be separate finding (oracle manipulation)
- Requires oracle to be exploitable

### Vector 3: Gas Griefing

**Theory:** Reentrant call consumes massive gas

**Result:** ⚠️ Possible LOW-MEDIUM severity issue
- Attacker can waste their own gas
- Doesn't cause fund loss
- Might be considered griefing/DOS

---

## 📊 Comparison: Router Validation Gap Scenarios

| Scenario | EVM Atomicity | Fund Loss? | Severity |
|----------|---------------|------------|----------|
| **User typo in address** | ✅ Preserved | ❌ NO | MEDIUM |
| **Malicious frontend** | ✅ Preserved | ❌ NO | MEDIUM |
| **ERC777 reentrancy** | ✅ Preserved | ❌ NO | MEDIUM |
| **Multi-hop to non-existent pool** | ✅ Preserved | ❌ NO | MEDIUM |
| **Wrong network** | ✅ Preserved | ❌ NO | MEDIUM |

**All scenarios result in gas waste + poor UX, not fund loss.**

---

## 💡 Real Escalation Vectors (Still to Explore)

While ERC777 reentrancy doesn't escalate severity, here are vectors that MIGHT:

### 1. Composability with Other Protocols

```solidity
// Protocol X integrates Router
contract ProtocolX {
    function doSomething() external {
        router.addLiquidity(...);
        // Protocol X assumes addLiquidity succeeds
        // Protocol X doesn't check return values
        // Protocol X continues execution with wrong state
    }
}
```

**This could be CRITICAL if:**
- Protocol X doesn't validate Router's success
- Protocol X makes financial decisions based on assumed success
- Users lose funds due to Protocol X's wrong assumptions

### 2. Read-Only Reentrancy

```solidity
// External contract reads stale data during reentrancy
contract Oracle {
    function getPrice() external view returns (uint256) {
        // Reads FPMM reserves
        return pool.reserve0() / pool.reserve1();
    }
}

// During Router swap:
Router calls FPMM.swap()
  ↓
FPMM sends tokens to recipient
  ↓
Recipient hook calls Oracle.getPrice()
  ↓
Oracle reads stale reserves (before FPMM updates state)
  ↓
Recipient makes decision based on stale price
```

**This is different from Router validation gap though.**

### 3. Flash Loan + Direction Flip Combined

```solidity
// Combine two findings
1. Flash loan $10M
2. Exploit direction flip attack (Finding #1)
3. During price manipulation, exploit Router validation gap somehow?
```

**This might be worth exploring.**

---

## 🎯 Recommendations

### For Finding #2 (Router Validation Gap)

**Keep as MEDIUM severity:**
- Technically accurate
- EVM atomicity protects funds
- Impact limited to gas waste + UX

**Submit to Cantina with:**
- Clear explanation of impact (gas waste, not fund loss)
- EVM atomicity analysis (shows technical depth)
- Industry standard comparison (Uniswap, SushiSwap validate)
- Defense-in-depth argument (contract-level validation important)

### For Finding New CRITICALs

**Focus efforts on:**
1. ✅ ReserveV2.sol (risk score 1,916)
2. ✅ FPMM rebalance mechanism (beyond direction flip)
3. ✅ Oracle manipulation vectors
4. ✅ CDP system bugs (Bold repo)
5. ✅ Integration vulnerabilities

---

## 📁 Files Created

1. **ERC777_REENTRANCY_POC.sol** - Complete Foundry test
   - Malicious ERC777 token implementation
   - Mock Router with vulnerability
   - Mock Factory
   - Comprehensive test with execution tracing

2. **ERC777_REENTRANCY_ANALYSIS.md** - This document
   - Test results
   - Atomicity analysis
   - Severity assessment
   - Alternative vectors

---

## 🏁 Final Verdict

### Router Validation Gap + ERC777 Reentrancy

**Severity:** MEDIUM (unchanged)

**Exploitability:** HIGH (easy to trigger)

**Impact:** LOW (gas waste only)

**Risk:** MEDIUM (HIGH exploitability × LOW impact)

**Status:** Submit as MEDIUM, focus efforts on finding new CRITICALs

---

**Next steps:** Move to ReserveV2.sol or FPMM rebalance() analysis for CRITICAL findings! 🎯
