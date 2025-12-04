# 🎯 Address Collision Attack - Can Attacker Deploy Malicious Contract?

## 🤔 The Question

**Can attacker:**
1. Deploy a malicious smart contract at a random address
2. Have Router interact with it because Router doesn't validate
3. Steal funds sent to that address?

---

## 📋 Two Attack Scenarios

### Scenario A: Random Collision (Birthday Attack)

**Attack Theory:**
```
1. Attacker deploys malicious contract at address X
2. Later, user tries to add liquidity to pool (tokenA, tokenB)
3. Router computes: poolAddress = getOrPrecomputeProxyAddress(tokenA, tokenB)
4. BY CHANCE, poolAddress == X (attacker's contract)
5. Router sends funds to X
6. Attacker's contract steals funds
```

### Scenario B: Targeted Precomputation

**Attack Theory:**
```
1. Attacker knows: poolAddress = factory.getOrPrecomputeProxyAddress(USDC, cUSD)
2. Attacker tries to deploy contract at EXACT same address
3. Router sends funds there
4. Attacker steals funds
```

---

## 🔬 Analysis: Scenario A (Random Collision)

### Is This Possible?

**NO - Computationally Infeasible**

### Why Not?

**Address Space Size:**
- Ethereum addresses: 160 bits = 2^160 possible addresses
- Number: ~1.46 × 10^48 addresses

**Collision Probability:**
```
To find ONE collision:
- Need ~2^80 attempts (birthday paradox)
- 2^80 = 1.2 × 10^24 attempts

Cost per deployment:
- Gas: ~100,000 gas
- At 50 gwei: ~0.005 ETH
- Total cost: 6 × 10^21 ETH

Time required:
- At 1 deployment/second: 38 billion years
- At 1M deployments/second: 38,000 years
```

**Verdict:** ❌ **NOT FEASIBLE**

Even if attacker had:
- Unlimited computing power
- Unlimited money
- Unlimited time

The probability is astronomically small.

---

## 🔬 Analysis: Scenario B (Targeted Precomputation)

### Is This Possible?

**Depends on CREATE3 implementation**

### How CREATE3 Works in Mento

**File:** `mento-core/contracts/swap/FPMMFactory.sol`

**Lines 412-421:**
```solidity
function _computeProxyAddressAndSalt(address token0, address token1)
    internal view
    returns (address, bytes32)
{
    // Step 1: Custom salt from token symbols
    bytes11 customSalt = bytes11(
        uint88(uint256(keccak256(abi.encodePacked(
            IERC20(token0).symbol(),
            IERC20(token1).symbol()
        ))))
    );

    // Step 2: Combine with Factory address
    bytes32 salt = bytes32(abi.encodePacked(
        address(this),  // ← FACTORY ADDRESS
        hex"00",
        customSalt
    ));

    // Step 3: Guarded salt (includes Factory address AGAIN)
    bytes32 guardedSalt = _efficientHash({
        a: bytes32(uint256(uint160(address(this)))),
        b: salt
    });

    // Step 4: CREATE3 address computation
    address proxyAddress = ICreateX(CREATEX).computeCreate3Address(guardedSalt);

    return (proxyAddress, salt);
}
```

### CREATE3 Address Formula

```
proxyAddress = CREATE3_COMPUTE(guardedSalt, Factory)

Where:
- guardedSalt = hash(Factory, salt)
- salt = concat(Factory, tokenSymbols)
```

**Key Point:** Address depends on **Factory address**

### Can Attacker Deploy at Same Address?

**Attempt 1: Direct CREATE3 Deployment**
```solidity
// Attacker tries:
address maliciousAddress = ICreateX(CREATEX).deployCreate3(guardedSalt, maliciousBytecode);

// Result: DIFFERENT ADDRESS
// Why? CREATE3 includes msg.sender (attacker) in computation
// Factory's deployment: CREATE3(guardedSalt, Factory)
// Attacker's deployment: CREATE3(guardedSalt, Attacker)
// Addresses will be DIFFERENT!
```

**Verdict:** ❌ **NOT POSSIBLE** (different msg.sender)

---

**Attempt 2: Deploy Before Factory**
```
1. Attacker predicts future Factory address
2. Attacker computes future pool address
3. Attacker deploys malicious contract at that address BEFORE Factory deploys
4. Later, Factory tries to deploy pool → address already taken
```

**Analysis:**
```
CREATE3 uses CREATE2 internally:
- CREATE2 reverts if address already has code
- Factory.deployFPMM() would REVERT
- Pool creation fails
- Attack fails (but at least funds not stolen)
```

**Verdict:** ❌ **NOT POSSIBLE** (deployment would fail)

---

**Attempt 3: SELFDESTRUCT + Redeploy**
```
1. Pool exists at address X
2. Attacker somehow destroys pool (SELFDESTRUCT)
3. Address X now empty
4. Attacker deploys malicious contract at X
5. Users send funds to X (thinking it's pool)
```

**Analysis:**
```
Problems:
- Attacker can't SELFDESTRUCT pool (not owner)
- Even if possible, would need same deployment params
- Post-merge, SELFDESTRUCT being deprecated
- CREATE3 would still use different msg.sender
```

**Verdict:** ❌ **NOT POSSIBLE** (can't control pool destruction)

---

**Attempt 4: Front-Run Pool Creation**
```
1. Factory owner calls deployFPMM(tokenA, tokenB)
2. Attacker sees transaction in mempool
3. Attacker front-runs with own deployment to same address
```

**Analysis:**
```
This fails because:
- Attacker's deployment uses Attacker as msg.sender
- Factory's deployment uses Factory as msg.sender
- Different msg.sender → Different address
- No collision
```

**Verdict:** ❌ **NOT POSSIBLE**

---

## 🎯 BUT WAIT - Is There Another Vector?

### Attack Vector: Malicious Token Contract

**The Real Attack:**

Instead of deploying at pool address, attacker controls TOKEN address!

```
Attack Flow:
1. Attacker deploys malicious token at address T
2. Token T implements ERC20 interface
3. User calls Router.addLiquidity(T, USDC, ...)
4. Router computes: pool = getOrPrecomputeProxyAddress(T, USDC)
5. Pool doesn't exist (no one created it yet)
6. Router transfers T tokens to pool address
7. Router transfers USDC to pool address
8. Router calls pool.mint() → REVERTS (no pool)
9. Transaction reverts, funds safe (EVM atomicity)
10. BUT: Token T had ERC777 hooks → See reentrancy attacks!
```

**This is NOT an address collision attack.**
**This is the ERC777 reentrancy vector we already analyzed.**

---

## 🔍 Different Attack: Contract Deployment at Precomputed Address

### What If Attacker Uses CREATE2?

**Theory:**
```
1. Attacker uses CREATE2 to deploy at specific address
2. Finds salt that produces same address as pool
3. Deploys malicious contract there
```

**Analysis:**
```solidity
CREATE2 address = hash(
    0xff,
    deployer,
    salt,
    keccak256(bytecode)
)

To match CREATE3 address from Factory:
- Need to find salt + bytecode combination
- That produces same hash
- This is:
  * Computationally infeasible (2^160 preimage attack)
  * Would take 2^80 attempts minimum
  * Astronomically expensive
```

**Verdict:** ❌ **NOT FEASIBLE**

---

## 🎯 What IS The Real Router Vulnerability?

### Not Address Collision, But:

**1. Lack of Pool Validation**
```solidity
// Router.sol:addLiquidity
address pool = poolFor(tokenA, tokenB, defaultFactory);
// ❌ No check: require(factory.isPool(pool), "Pool doesn't exist");

_safeTransferFrom(tokenA, user, pool, amountA);
_safeTransferFrom(tokenB, user, pool, amountB);

IFPMM(pool).mint(user); // ← Reverts if pool doesn't exist
// Result: Transaction reverts, gas wasted
```

**Impact:**
- ✅ Transaction reverts (EVM atomicity)
- ✅ Funds are safe
- ❌ User wastes gas (~$5-50)
- ❌ Poor UX

**Severity:** MEDIUM (not CRITICAL)

---

**2. ERC777 Reentrancy During Transfers**
```solidity
_safeTransferFrom(ERC777_TOKEN, user, pool, amount);
// ↓
// ERC777 hook fires
// ↓
// Reentrancy possible (see reentrancy analysis)
```

**Impact:** Depends on what external contracts do during reentrancy

**Severity:** CRITICAL (if read-only reentrancy found in integrations)

---

## 📊 Address Attack Feasibility Matrix

| Attack Method | Address Control? | Deployment Cost | Time Required | Feasibility |
|---------------|------------------|-----------------|---------------|-------------|
| **Random Collision** | ❌ NO | $10^21 ETH | 38B years | ❌ IMPOSSIBLE |
| **Targeted CREATE3** | ❌ NO | N/A | N/A | ❌ IMPOSSIBLE (different sender) |
| **Front-Run Deploy** | ❌ NO | Low | Instant | ❌ IMPOSSIBLE (different sender) |
| **CREATE2 Collision** | ❌ NO | $10^21 ETH | 38B years | ❌ IMPOSSIBLE |
| **SELFDESTRUCT Redeploy** | ❌ NO | N/A | N/A | ❌ IMPOSSIBLE (can't destroy pool) |
| **Malicious Token** | ✅ YES | Low | Instant | ✅ POSSIBLE (but not address collision) |

---

## 🎯 Conclusion

### Question 1: Can attacker deploy contract at precomputed address?

**Answer: NO**

**Why not:**
1. CREATE3 includes Factory address in computation
2. Attacker can't use Factory as msg.sender
3. Address collision is computationally infeasible (2^160)
4. CREATE2 to same address also infeasible

**Router validation gap does NOT enable this attack.**

---

### Question 2: What CAN attacker do?

**Answer: Control the TOKEN, not the POOL address**

**Attack vectors:**
1. Deploy malicious ERC777 token
2. Use reentrancy during transfers
3. Exploit read-only reentrancy in integrations
4. Manipulate oracle timing
5. See: ERC777_MENTO_SPECIFIC_EXPLOITABILITY.md

---

## 💡 Key Takeaways

### Router Validation Gap:

**What it IS:**
- Missing pool existence check
- Causes gas waste on failed transactions
- Poor UX with confusing errors

**What it is NOT:**
- Does NOT enable address collision attacks
- Does NOT enable fund theft directly
- Does NOT bypass CREATE3 security

**Severity: MEDIUM**

---

### Address Collision Attacks:

**Are they possible?**
- ❌ NO for Mento's CREATE3 implementation
- ❌ NO due to computational infeasibility
- ❌ NO due to different msg.sender

**Security of CREATE3:**
- ✅ Prevents unauthorized deployments
- ✅ Prevents address prediction attacks
- ✅ Includes deployer in address computation

---

## 🔍 Visual Comparison

### Attack That DOESN'T Work:
```
Attacker
  ↓
  Deploys contract at address X
  ↓
User calls Router(tokenA, tokenB)
  ↓
Router computes pool address
  ↓
Address = X (by chance) ← DOESN'T HAPPEN (2^160 impossible)
  ↓
Router sends funds to X
```

### Attack That DOES Work (Reentrancy):
```
Attacker
  ↓
  Deploys malicious ERC777 token
  ↓
User calls Router(ERC777, USDC)
  ↓
Router transfers ERC777 ← Hook fires here!
  ↓
Reentrancy attack
  ↓
Read stale reserves / Manipulate state
```

---

## 🎯 Action Items

### What to Test:

✅ **1. Read-Only Reentrancy** (CRITICAL priority)
- Check if external contracts read stale FPMM reserves
- Focus on CDPLiquidityStrategy integration

✅ **2. Oracle Manipulation** (HIGH priority)
- Check oracle read timing in swap()

❌ **3. Address Collision** (DON'T test this)
- Not feasible
- Not a vulnerability
- Waste of time

---

### Where to Focus Efforts:

**Priority 1:** Read-Only Reentrancy
```
File: FPMM.sol
Lines: 403-500
Focus: Reserve update timing
```

**Priority 2:** Oracle Manipulation
```
File: FPMM.sol
Lines: 417-423
Focus: _getRateFeed() timing
```

**Priority 3:** CDP Integration
```
File: CDPLiquidityStrategy.sol
Full file
Focus: FPMM interactions
```

---

**Address collision attacks are NOT a vulnerability in Mento's CREATE3 implementation. Focus on reentrancy vectors instead! 🎯**
