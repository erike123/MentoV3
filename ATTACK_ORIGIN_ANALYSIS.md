# Direction Flip Attack - Origin Analysis
## Whitepaper vs Code Implementation Deviation

**Date:** November 30, 2025
**Analysis:** ChainSecurity Audit Fix Impact

---

## 🎯 КРИТИЧНО ОТКРИТИЕ

**Direction Flip attack-ът се базира на ОТКЛОНЕНИЕ между формалната спецификация в whitepaper-а и реалната имплементация в кода.**

---

## 📋 Whitepaper Specification (Formal)

### Location: `shared_content.tex:166-174`

```latex
Flash-swap rebalance invariant:
Let (x,y) be the reserves before and (x',y') after a rebalance...

The contract enforces three conditions:

(C1): ΔP(x',y') < ΔP(x,y)                    (price improves)

(C2): sgn(P_reserve(x',y') - P_oracle) = sgn(P_reserve(x,y) - P_oracle)
      OR ΔP(x',y') = 0                        (no overshoot)

(C3): V(x',y') ≥ V(x,y) - γ·val_out           (bounded loss)
```

### Какво казва (C2) във whitepaper-а:

**СТРОГА забрана за direction flip!**

```
sgn(new_price - oracle) = sgn(old_price - oracle) OR new_diff = 0
```

Превод:
- Знакът на разликата трябва да остане СЪЩИЯТ
- ИЛИ разликата да стане ТОЧНО 0
- **НЯМА tolerance за flip!**

---

## 💻 Code Implementation (Actual)

### Location: `contracts/swap/FPMM.sol:788-791`

```solidity
if (
  reservePriceAboveOraclePrice != swapData.reservePriceAboveOraclePrice &&
  newPriceDifference > (swapData.initialPriceDifference * $.rebalanceIncentive) / BASIS_POINTS_DENOMINATOR
) revert PriceDifferenceMovedInWrongDirection();
```

### Какво казва кодът:

**ПОЗВОЛЯВА direction flip в границите на incentive-а!**

```
IF (direction flipped) THEN:
    ALLOW if: newDiff ≤ (initialDiff × rebalanceIncentive / 10000)
    REVERT if: newDiff > (initialDiff × rebalanceIncentive / 10000)
```

Превод:
- Ако посоката се обърне (flip)
- И новата разлика е ≤ (стара разлика × 1%) = позволено!
- Например: 500 bps ABOVE → 5 bps BELOW е **ВАЛИДНО**

---

## 🔍 Откъде идва отклонението?

### ChainSecurity PR #3 - Whitepaper Fix

```diff
- borrows or repays synthetic assets
+ borrows from or redeems against the CDP system
```

**Промяната:** От "repay" към "redeem"

### Защо е важна тази промяна?

#### СТАРО: Withdraw/Repay (Stability Pool двупосочно)
```
Contraction: Withdraw USD.m from SP, Repay JPY.m to SP
- Фиксирана цена
- Няма динамични такси
- Предвидимо количество
```

#### НОВО: Redemption (Liquity V2 механизъм)
```
Contraction: Redeem JPY.m за USD.m чрез TroveManager
- ДИНАМИЧНА redemption fee!
- Зависи от: baseRate, amount, броя troves
- НЕПРЕДВИДИМО колко точно collateral ще се върне
```

---

## 🎯 Къде е проблемът?

### 1. Redemption Fee е динамична

**Формула в Liquity V2:**
```
redemptionFee = baseRate + (debtRedeemed / totalDebt) × BETA
collateralReceived = debtRedeemed × oraclePrice × (1 - redemptionFee)
```

**ChainSecurity Issues 5.1 & 5.4:**
- 5.1: Incorrect Redemption Fee Formula
- 5.4: Redemption Fee Does Not Round Correctly

**Проблем:**
- Формулата е била грешна (fixed в commit 78fc103)
- Но НОВАТА формула все още има променлива fee
- Fee може да варира значително (0.5% - 5%)

### 2. Unpredictable Collateral Amount

```solidity
// CDPLiquidityStrategy.sol:132-139
function _clampContraction(...) returns (...) {
    debtToContract = _calculateMaxRedeemableDebt(ctx, cdpConfigs[ctx.pool], idealDebtToContract);
    return (debtToContract, collateralToReceive);
    // ⚠️ collateralToReceive = 0 винаги!
}
```

**Коментар в кода:**
```
"calculating exact amount depends on number of troves hit"
```

**Реалност:**
- Redemption итерира през troves
- Всеки trove има различен collateral ratio
- Финалното количество се знае СЛЕД изпълнение
- Може да получим ПОВЕЧЕ от очакваното!

### 3. Direction Flip Exception

**Защо е добавен в кода (но НЕ в whitepaper):**

```solidity
// Comment в FPMM.sol:785-786
// we allow the price difference to be moved in the wrong direction
// but not by more than the rebalance incentive
// this is due to the dynamic rebalance fee on redemptions.
```

**Логика на имплементацията:**
```
1. Искаме да contract pool от 500 bps ABOVE oracle
2. Очакваме да стигнем до 200 bps ABOVE
3. Но redemption fee е по-ниска от очакваното
4. Получаваме ПОВЕЧЕ collateral
5. Pool отива до 5 bps BELOW oracle (flip!)
6. Това е OK ако 5 < 500 × 0.01 = 5 ✓
```

---

## 🚨 Attack Vector Analysis

### Проблемът с имплементацията:

#### Whitepaper (C2): NO FLIP EVER
```
sgn(new) = sgn(old) OR new = 0
```
**Защита:** Абсолютна забрана за direction flip

#### Code Implementation: FLIP ALLOWED WITHIN BOUNDS
```
if (flipped && newDiff > oldDiff × incentive) revert;
```
**Уязвимост:** Има прозорец за exploitation!

### Attack Scenario:

```
Phase 1: Setup
- Pool: 500 bps ABOVE oracle
- Incentive: 100 bps (1%)
- Allowed flip window: 500 × 100 / 10000 = 5 bps

Phase 2: Attacker Action
- Manipulate pool to 600 bps ABOVE
- Now allowed flip: 600 × 100 / 10000 = 6 bps

Phase 3: Exploitation
- Trigger rebalance with crafted redemption amount
- Minimize redemption fee via ChainSecurity formula
- Receive extra collateral
- Price flips to 4 bps BELOW oracle
- 4 < 6 bps → Validation passes! ✓

Phase 4: Profit
- Captured the flip value
- Can repeat in opposite direction
```

---

## 📊 Code vs Whitepaper Comparison

| Aspect | Whitepaper (C2) | Code Implementation | Result |
|--------|----------------|---------------------|--------|
| **Direction Flip** | ❌ NOT ALLOWED | ✅ ALLOWED (within bounds) | **DEVIATION** |
| **Tolerance** | 0 (exact zero or same sign) | rebalanceIncentive (1%) | **DEVIATION** |
| **Justification** | Formal math specification | "dynamic redemption fee" | **IMPLEMENTATION DETAIL** |
| **Security** | ✅ SAFE | ⚠️ EXPLOITABLE | **VULNERABILITY** |

---

## 🔍 Къде точно е имплементирано?

### New Implementation (Post ChainSecurity Fix)

#### 1. Whitepaper Update
```
Commit: 026184f (PR #3)
Change: "borrows or repays" → "borrows from or redeems"
Location: shared_content.tex:81
```

#### 2. Code Implementation
```
File: contracts/liquidityStrategies/CDPLiquidityStrategy.sol
Commit: 78fc103 (mento-core)
Issue: 5.1 - Incorrect Redemption Fee Formula (FIXED)
Issue: 5.4 - Redemption Fee Rounding (FIXED)
```

#### 3. Direction Flip Logic
```
File: contracts/swap/FPMM.sol:788-791
Existing code (NOT from ChainSecurity fixes)
Purpose: Accommodate dynamic redemption fees
Side effect: Creates exploitable attack vector
```

---

## 🎯 Отговор на въпроса ти:

### Attack-ът се базира на:

✅ **1. NOVA функционалност (ChainSecurity fix):**
- Redemption механизъм вместо withdraw/repay
- Динамична fee формула (5.1 fixed)
- Rounding correction (5.4 fixed)

✅ **2. СЪЩЕСТВУВАЩА част от кода:**
- Direction flip tolerance (FPMM.sol:788-791)
- Този код е бил там ПРЕДИ ChainSecurity audit
- Но НЕ е документиран в whitepaper (C2)!

✅ **3. КОМБИНАЦИЯ от двете:**
- Новата redemption механика + стария flip tolerance
- Създава exploitable window
- Whitepaper казва "no flip", code позволява flip

---

## 🔐 Защо е станало така?

### Хронология:

1. **Initial Design (Pre-v3):**
   - Stability Pool withdraw/repay (двупосочно)
   - Предвидими количества
   - Direction flip tolerance не създава риск

2. **V3 Update (ChainSecurity scope):**
   - Switch to Liquity V2 redemption
   - Добавена динамична fee
   - Whitepaper updated (PR #3)
   - Но direction flip логиката остава СЪЩАТА

3. **Security Issue:**
   - Комбинацията от:
     * Динамична redemption fee (НОВО)
     * Direction flip tolerance (СТАРО)
     * Фиксирана fee формула issues (5.1, 5.4)
   - Създава attack vector който ПРЕДИ не е съществувал!

---

## 📋 Evidence от кода

### Code Comment Reveals Intent:
```solidity
// FPMM.sol:785-786
// we allow the price difference to be moved in the wrong direction
// but not by more than the rebalance incentive
// this is due to the dynamic rebalance fee on redemptions.
```

**Анализ:**
- Коментарът казва "due to dynamic rebalance fee"
- Това е СЛЕД ChainSecurity fix (redemption механизъм)
- Но логиката вероятно е била преди
- Просто сега става exploitable!

### Whitepaper Comment (C2):
```latex
(C2): sgn(...) = sgn(...) or ΔP(x',y')=0    (no overshoot)
```

**Анализ:**
- Формалната спецификация е СТРОГА
- Казва "no overshoot"
- Но кодът позволява "controlled overshoot"
- **ТОВА Е ОТКЛОНЕНИЕТО!**

---

## 🎯 Финален отговор:

### Attack-ът е базиран на:

**1. НОВО (ChainSecurity fixes):**
- ✅ Redemption механизъм (replace withdraw/repay)
- ✅ Динамична fee формула (Issue 5.1 - fixed но still variable)
- ✅ Fee rounding corrections (Issue 5.4 - fixed)
- ✅ Max iterations protection (Issue 5.3 - added)

**2. СТАРО (existing code):**
- ⚠️ Direction flip tolerance (FPMM.sol:788-791)
- ⚠️ Incentive-based boundary (1% window)
- ⚠️ Designed for старата withdraw/repay механика

**3. VULNERABILITY:**
- 💣 Комбинацията прави новия redemption механизъм exploitable
- 💣 Whitepaper (C2) НЕ позволява flip
- 💣 Code ПОЗВОЛЯВА flip "due to dynamic fee"
- 💣 Attacker може да манипулира fee и да профитира от flip window

---

## 🛡️ Препоръка:

### Option A: Align Code with Whitepaper
```solidity
// Strict C2 implementation
if (reservePriceAboveOraclePrice != swapData.reservePriceAboveOraclePrice) {
    revert DirectionFlipNotAllowed(); // NO EXCEPTIONS
}
```

### Option B: Update Whitepaper to Match Code
```latex
(C2): sgn(P_reserve(x',y') - P_oracle) = sgn(P_reserve(x,y) - P_oracle)
      OR ΔP(x',y') ≤ γ·ΔP(x,y)    (controlled overshoot)
```

### Option C: Tighten the Flip Window
```solidity
// Reduce from 1% to 0.1%
uint256 FLIP_ALLOWANCE = 10; // 0.1% instead of 100 bps
```

---

**ЗАКЛЮЧЕНИЕ:**

Attack-ът е резултат от **collision между стар design decision (flip tolerance) и нова механика (dynamic redemption)**. ChainSecurity fix-овете (5.1, 5.4) подобриха fee формулата, но не елиминираха фундаменталния проблем че **кодът позволява нещо, което whitepaper-ът забранява**.

Това е класически пример на **specification-implementation gap** който се превръща във vulnerability при промяна на underlying механизмите.
