# 🔍 Къде да търсиш още findings & Router Validation Escalation

## 📋 Текущи Findings

### ✅ Finding #1: Direction Flip Attack (FPMM.sol)
- **Severity:** CRITICAL
- **Status:** Ready for submission
- **Impact:** $14.3M/year loss

### ⚠️ Finding #2: Router Validation Gap (Router.sol)
- **Severity:** MEDIUM (downgraded from CRITICAL)
- **Status:** Ready but може да се подобри
- **Impact:** Gas waste + Poor UX
- **Problem:** Трябва да намериш escalation vector за да го направиш CRITICAL отново

---

## 🎯 ПРИОРИТЕТ 1: Router Validation Gap - Escalation Vectors

### Как да го ескалираш до CRITICAL?

Трябва да намериш сценарий където **EVM atomicity НЕ защитава funds**. Ето къде да търсиш:

### A) ERC777 Token Hooks / Reentrancy

**Идея:** Ако някой token е ERC777 или има hooks, може да има reentrancy по време на transfer.

**Къде да гледаш:**
```solidity
// Router.sol:addLiquidity
_safeTransferFrom(tokenA, _msgSender(), pool, amountA); // ← Hook тук?
_safeTransferFrom(tokenB, _msgSender(), pool, amountB); // ← Или тук?
IFPMM(pool).mint(to); // ← Revert trace
```

**Attack scenario:**
1. TokenA е ERC777 с malicious hook
2. User calls `addLiquidity(TokenA, TokenB, ...)`
3. During `_safeTransferFrom(TokenA)`, hook се изпълнява
4. Hook calls друг Router function преди mint()
5. Може да създаде inconsistent state?

**Как да тестваш:**
- Deploy ERC777 token с hooks
- Hook callback към Router functions
- Виж дали може да се счупи atomicity

### B) Cross-Contract Reentrancy (Read-Only Reentrancy)

**Идея:** Router calls FPMM, но преди FPMM да обнови state, external contract чете "stale" data.

**Къде да гледаш:**
```solidity
// Router._swap()
for (uint256 i = 0; i < routes.length; i++) {
    IRPool(currentPool).swap(amount0Out, amount1Out, to, ""); // ← External call
}
```

**Attack scenario:**
1. Multi-hop swap: PoolA → PoolB → PoolC
2. PoolA.swap() sends tokens to PoolB но не revert
3. PoolB не съществува → tokens stuck там
4. Transaction revert НО PoolA вече е update-нал state?

**Как да тестваш:**
- Check дали FPMM.swap() update-ва state ПРЕДИ external calls
- Check дали има re-entrancy protection

### C) Flash Loan Attack Combined

**Идея:** Използвай flash loan + Router validation gap за по-сложна атака.

**Attack scenario:**
1. Flash loan $10M
2. Create fake pool address via Factory.getOrPrecomputeProxyAddress()
3. Call Router с non-existent pool
4. Somehow extract value преди transaction revert?

**Къде да гледаш:**
- Има ли flash loan support в FPMM?
- Може ли да се комбинира с direction flip attack?

### D) Griefing Attack (Lower severity но real impact)

**Идея:** Attacker може да waste gas на други users systematically.

**Attack scenario:**
1. Attacker monitors mempool
2. Вижда че user calls Router.addLiquidity(tokenA, tokenB)
3. Attacker front-runs и creates valid pool but с wrong parameters
4. User transaction goes to wrong pool → grief

**Impact:**
- Не е fund loss но е DOS/griefing
- Може да се rate-ва като MEDIUM-HIGH

### E) Composability - Protocol Integration Attack

**Идея:** Друг protocol интегрира Router и relies on него за validation.

**Attack scenario:**
1. Protocol X uses Router за swaps
2. Protocol X assumes Router validates pools
3. Protocol X doesn't do own validation
4. Attacker exploits Protocol X via Router validation gap

**Къде да гледаш:**
- Check дали има liquidity strategies които integrate Router
- Check CDPLiquidityStrategy.sol
- Check дали има composer contracts

---

## 🔎 ПРИОРИТЕТ 2: Нови Findings в High-Risk Contracts

### Target #1: ReserveV2.sol (Risk Score: 1,916) ⚠️⚠️⚠️

**Защо е high-risk:**
- Highest risk score
- Manages collateral reserve
- External calls to exchanges
- Fee calculations

**Къде да гледаш:**
```bash
File: mento-core/contracts/swap/ReserveV2.sol
```

**Attack vectors да проверим:**
- [ ] Oracle manipulation in reserve calculations
- [ ] Reentrancy in collateral operations
- [ ] Access control на exchange functions
- [ ] Fee calculation bugs
- [ ] Integer overflow/underflow
- [ ] Rounding errors in reserve ratios

**Специфични функции да check-неш:**
- `addCollateralAsset()`
- `removeCollateralAsset()`
- `transferCollateralAsset()`
- `getReserveRatio()`
- Fee collection functions

### Target #2: FPMM.sol (Risk Score: 1,456) - Beyond Direction Flip

**Вече имаш direction flip, но гледай за:**

#### A) Rebalance Mechanism Bugs
```solidity
// FPMM.sol:~line 500+
function rebalance() external {
    // Check for bugs в:
    - Oracle price fetching
    - Fee calculations during rebalance
    - State updates order
    - Reentrancy protection
}
```

**Potential issues:**
- [ ] Oracle manipulation during rebalance
- [ ] Fee calculation overflow
- [ ] Rebalance infinity loop
- [ ] Front-running rebalance for profit

#### B) mint() / burn() Math Errors
```solidity
// Line 343-363: mint()
liquidity = Math.min((amount0 * totalSupply_) / $.reserve0, (amount1 * totalSupply_) / $.reserve1);
```

**Check:**
- [ ] Division by zero if reserve0 or reserve1 = 0
- [ ] Rounding errors in liquidity calculation
- [ ] First depositor attack (too much power?)
- [ ] Minimum liquidity bypass

#### C) swap() + Rebalance Interaction
```solidity
// Line 403+: swap()
// Calls _rebalanceCheck() internally
```

**Check:**
- [ ] Може ли да се bypass rebalance check?
- [ ] Race condition between swap and rebalance?
- [ ] Oracle stale data during swap?

### Target #3: TradingLimitsV2.sol (Risk Score: 403)

**Защо е интересен:**
- Library for trading limits
- Math operations
- State updates

**Къде да гледаш:**
```bash
File: mento-core/contracts/libraries/TradingLimitsV2.sol
```

**Attack vectors:**
- [ ] Bypass trading limits
- [ ] Integer overflow in limit calculations
- [ ] Timestamp manipulation
- [ ] Limit reset logic bugs

### Target #4: VirtualPoolFactory.sol (Risk Score: 466)

**Защо е интересен:**
- CREATE3 deployment like FPMMFactory
- Virtual pool creation

**Къде да гледаш:**
```bash
File: mento-core/contracts/swap/virtual/VirtualPoolFactory.sol
```

**Attack vectors:**
- [ ] Deployment access control
- [ ] Virtual pool validation
- [ ] Similar issues to FPMMFactory?

### Target #5: CDPLiquidityStrategy.sol (Risk Score: 380)

**Защо е интересен:**
- Connects CDP system to FPMM
- May have integration bugs

**Къде да гледаш:**
```bash
File: mento-core/contracts/liquidityStrategies/CDPLiquidityStrategy.sol
```

**Attack vectors:**
- [ ] Integration bugs между CDP и FPMM
- [ ] Liquidity calculation errors
- [ ] Access control
- [ ] Oracle price manipulation impact

---

## 🔎 ПРИОРИТЕТ 3: Bold Repository (CDP System)

### Target #1: BorrowerOperations.sol

**Къде да гледаш:**
```bash
File: bold/contracts/src/BorrowerOperations.sol
```

**Attack vectors:**
- [ ] Trove manipulation
- [ ] Collateral calculation bugs
- [ ] Interest rate manipulation
- [ ] Liquidation bypass

### Target #2: FXPriceFeed.sol (Risk Score: 306)

**Защо е critical:**
- Oracle for FX prices
- If compromised → massive impact

**Attack vectors:**
- [ ] Price manipulation
- [ ] Stale price data
- [ ] Fallback oracle bugs
- [ ] Circuit breaker bypass

### Target #3: StabilityPool.sol

**Attack vectors:**
- [ ] Liquidation gaming
- [ ] Reward calculation bugs
- [ ] Deposit/withdrawal manipulation

---

## 🎯 ПРИОРИТЕТ 4: Integration Points (Cross-Contract Attacks)

### A) Router ↔ FPMM Integration

**Check за:**
- [ ] State inconsistency between Router and FPMM
- [ ] Reentrancy via Router → FPMM → callback → Router
- [ ] Flash loan + Router + FPMM combo attack

### B) FPMM ↔ Reserve Integration

**Check за:**
- [ ] Reserve ratio manipulation via FPMM
- [ ] Collateral asset attacks through FPMM swaps

### C) CDP ↔ FPMM Integration (via CDPLiquidityStrategy)

**Check за:**
- [ ] Liquidity withdrawal bugs
- [ ] Collateral calculation errors
- [ ] Integration between Bold CDP and Mento FPMM

---

## 🔎 ПРИОРИТЕТ 5: Common Smart Contract Bugs

### Checklist за всеки contract:

#### Access Control
- [ ] Missing `onlyOwner` modifiers
- [ ] Role-based access bugs
- [ ] Privilege escalation

#### Reentrancy
- [ ] Missing `nonReentrant` guards
- [ ] Read-only reentrancy
- [ ] Cross-contract reentrancy

#### Oracle Issues
- [ ] Stale price data
- [ ] Oracle manipulation
- [ ] Fallback oracle bugs
- [ ] Circuit breaker bypass

#### Math Errors
- [ ] Integer overflow/underflow (should be safe in 0.8.24 but check)
- [ ] Division by zero
- [ ] Rounding errors
- [ ] Loss of precision

#### Fee Calculations
- [ ] Fee bypass
- [ ] Fee calculation overflow
- [ ] Incorrect fee distribution

#### Token Handling
- [ ] ERC777 reentrancy
- [ ] Fee-on-transfer tokens
- [ ] Deflationary tokens
- [ ] Rebasing tokens

---

## 📊 Attack Vector Checklist по Contract

### FPMM.sol
```
✅ Direction flip attack (намерен)
⏳ Rebalance manipulation
⏳ Oracle price manipulation
⏳ mint/burn math errors
⏳ First depositor attack
⏳ Minimum liquidity bypass
⏳ Fee calculation bugs
⏳ Reentrancy (има nonReentrant but check thoroughly)
```

### Router.sol
```
⚠️ Validation gap (намерен, needs escalation)
⏳ ERC777 reentrancy during transfers
⏳ Cross-contract reentrancy
⏳ Flash loan combo attack
⏳ Griefing attack
⏳ Multi-hop swap bugs
⏳ Zap function bugs
```

### FPMMFactory.sol
```
✅ CREATE3 deployment secure (checked)
⏳ Access control на deployFPMM
⏳ Implementation whitelist bypass
⏳ getOrPrecomputeProxyAddress manipulation
```

### ReserveV2.sol
```
⏳ Reserve ratio manipulation
⏳ Collateral asset manipulation
⏳ Oracle manipulation
⏳ Fee calculation errors
⏳ Access control bugs
```

---

## 🛠️ Как да тестваш теориите си

### Method 1: Code Review
```bash
# Read the contract
code "C:\Users\Erik\Desktop\MentoV3 audit\mento-core\contracts\swap\ReserveV2.sol"

# Search for patterns
grep -n "external\|public" ReserveV2.sol
grep -n "onlyOwner" ReserveV2.sol
grep -n "safeTransfer" ReserveV2.sol
```

### Method 2: Foundry Tests
```solidity
// Create PoC test
function testRouterReentrancy() public {
    // 1. Deploy ERC777 with malicious hook
    // 2. Call Router.addLiquidity()
    // 3. Hook calls Router again
    // 4. Check if state is broken
}
```

### Method 3: Ask Claude to Analyze
```
"Can you analyze ReserveV2.sol for oracle manipulation vectors?"
"Check FPMM.sol mint() function for first depositor attack"
"Look for reentrancy in Router._swap() function"
```

---

## 💡 Tips за да намериш CRITICAL findings

### Tip #1: Следвай парите
- Къде са the biggest funds? → Reserve, FPMM pools
- Как могат да се извлекат? → swaps, rebalance, liquidity operations

### Tip #2: Следвай external calls
```solidity
// Всеки external call е potential attack vector
pool.swap()           // ← What if pool is malicious?
oracle.getPrice()     // ← What if price is manipulated?
token.transfer()      // ← What if token has hooks?
```

### Tip #3: Комбинирай attacks
- Direction flip + Flash loan
- Router validation gap + ERC777 reentrancy
- Oracle manipulation + Rebalance timing

### Tip #4: Гледай за edge cases
```solidity
// What if totalSupply = 0?
// What if reserve0 = 0?
// What if oracle returns 0?
// What if user sends 0 amount?
```

### Tip #5: Check audit fixes
- ChainSecurity намери 18 issues в mento-core
- Провери дали fix-ът е правилен
- Може да има regression bugs

---

## 🎯 Action Plan (Next 48 Hours)

### Day 1 Morning (4 hours)
1. ✅ **ReserveV2.sol deep dive**
   - Read entire file
   - Map all external calls
   - Check oracle integration
   - Look for math errors

2. ✅ **FPMM.sol rebalance analysis**
   - Focus on rebalance() function
   - Check oracle manipulation vectors
   - Look for front-running opportunities

### Day 1 Afternoon (4 hours)
3. ✅ **Router escalation research**
   - Test ERC777 reentrancy theory
   - Check cross-contract reentrancy
   - Look for composability issues

4. ✅ **TradingLimitsV2.sol review**
   - Check limit bypass vectors
   - Math errors in calculations

### Day 2 Morning (4 hours)
5. ✅ **Bold CDP system**
   - BorrowerOperations.sol
   - FXPriceFeed.sol oracle manipulation
   - StabilityPool.sol liquidation bugs

6. ✅ **Integration testing**
   - Router ↔ FPMM
   - FPMM ↔ Reserve
   - CDP ↔ FPMM

### Day 2 Afternoon (4 hours)
7. ✅ **Write PoCs for new findings**
8. ✅ **Strengthen existing findings**
9. ✅ **Prepare final submissions**

---

## 📝 Tracking Template

```markdown
## New Finding: [NAME]

**Contract:** [File.sol]
**Function:** [functionName()]
**Line:** [123-145]

**Severity:** CRITICAL / HIGH / MEDIUM / LOW

**Attack Vector:**
1. Step 1
2. Step 2
3. Profit

**Impact:**
- Financial: $X loss potential
- Affected users: [who]
- Exploitability: [easy/medium/hard]

**PoC:**
```solidity
// Foundry test here
```

**Fix:**
```solidity
// Recommended code change
```

**Status:**
- [ ] PoC written
- [ ] Tested
- [ ] Report written
- [ ] Ready for Cantina
```

---

## 🏆 Success Metrics

### Goal: 3-5 CRITICAL/HIGH findings total

**Current:**
- ✅ 1 CRITICAL (Direction Flip)
- ⚠️ 1 MEDIUM (Router Validation - needs escalation)

**Target:**
- 🎯 2-3 more CRITICAL/HIGH findings
- 🎯 Escalate Router Validation to CRITICAL
- 🎯 Total: 4-5 CRITICAL findings

**Prize Potential:**
- $60,000 total prize pool
- Multiple CRITICAL findings → larger share
- Quality > Quantity

---

## 🔥 The Most Promising Leads

**По приоритет на вероятност за CRITICAL:**

1. **🔥🔥🔥 ReserveV2.sol** - Highest risk score, manages huge funds
2. **🔥🔥 FPMM rebalance mechanism** - Already have direction flip, може да има повече
3. **🔥🔥 Router + ERC777 reentrancy** - Може да escalate validation gap
4. **🔥 FXPriceFeed oracle manipulation** - Oracle bugs are often CRITICAL
5. **🔥 CDP liquidation bugs** - Liquity-based systems have history of bugs

---

**Започни с ReserveV2.sol и FPMM rebalance() - those are your best bets! 🎯**

**Успех! 🚀**
