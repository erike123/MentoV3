# Cantina Competition Scope - Mento V3

## 🎯 Competition Overview

**Competition:** Mento-V3
**Organizer:** Mento Labs
**Prize Pool:** $60,000 in USDC
**Status:** Live (14 days remaining as of Dec 3, 2025)
**Competition URL:** https://cantina.xyz/competitions/fe8e03b1-f8db-4698-8a21-44b3a862e434

---

## ✅ What IS In Scope

### **SMART CONTRACTS ONLY**

This is a **pure smart contract security audit**. The competition focuses exclusively on on-chain Solidity code.

### Repositories In Scope

#### 1. **mento-core**
- **Commit:** `78fc103fab67e798258621e04176e25561b6f093`
- **Components:**
  - Liquidity strategies (CDP, Reserve)
  - Swap contracts (FPMM, Router, VirtualPool)
  - Oracle adapters
  - Trading limits
  - Token contracts
- **File Count:** ~18 contract files

**Key Contracts:**
- `FPMM.sol` - Fixed Price Market Maker
- `Router.sol` - Swap router
- `FPMMFactory.sol` - Pool factory
- `ReserveV2.sol` - Reserve management
- `VirtualPoolFactory.sol` - Virtual pool creation
- `TradingLimitsV2.sol` - Trading limit library
- `CDPLiquidityStrategy.sol` - CDP strategy
- Oracle adapters

#### 2. **bold**
- **Commit:** `d8735b6ecd5b3915918340cf278868703d845fb6`
- **Components:**
  - CDP (Collateralized Debt Position) system based on Liquity v2
  - Trove management and operations
  - Price feeds (FXPriceFeed)
  - Pool contracts (Active, Default, Stability, Collateral Surplus)
- **File Count:** ~28 contract files

**Key Contracts:**
- `ActivePool.sol`
- `BorrowerOperations.sol`
- `TroveManager.sol`
- `StabilityPool.sol`
- `FXPriceFeed.sol`
- `DefaultPool.sol`
- `CollSurplusPool.sol`

### Focus Areas

1. **Fixed Price Market Maker (FPMM)**
   - Programmatic rebalancing mechanisms
   - Oracle integration
   - Fee calculations
   - Liquidity management

2. **CDP System (Liquity v2 based)**
   - Trove operations
   - Liquidation logic
   - Stability pool mechanics
   - Collateral management

3. **Liquidity Strategies**
   - CDP liquidity strategy
   - Reserve liquidity strategy
   - Strategy interactions

4. **Oracle & Price Feeds**
   - Oracle adapters
   - FX price feeds
   - Price feed failsafes
   - Circuit breakers

5. **Router & Swap Logic**
   - Multi-hop swaps
   - Liquidity operations (add/remove)
   - Zap functions
   - Pool validation

---

## ❌ What is NOT In Scope

### Web2 Components - **EXCLUDED**

- ❌ **Frontend applications** (no React/Vue/Next.js code)
- ❌ **Backend APIs** (no Node.js/Express/Python servers)
- ❌ **Off-chain services** (no indexers, bots, keepers)
- ❌ **Web services** (no API endpoints, webhooks, REST APIs)
- ❌ **Infrastructure** (no Docker, Kubernetes, cloud configs)
- ❌ **Databases** (no MongoDB, PostgreSQL, Redis)
- ❌ **Middleware** (no message queues, caching layers)

### Other Exclusions

- ❌ Test files (unless they reveal contract bugs)
- ❌ Deployment scripts
- ❌ Documentation
- ❌ Known issues from previous audits (unless new)
- ❌ Centralization risks (governance assumed trusted)
- ❌ Gas optimizations (unless they enable attacks)

---

## 🔍 Scope Clarification

### Frontend References in Reports

You may notice **frontend/API references in some documents** (e.g., `bold/frontend/app/`). These are:

1. **Part of the repository** but **NOT in audit scope**
2. **Mentioned in attack scenarios** (e.g., "malicious frontend provides bad inputs")
3. **Context for understanding** user interaction flow
4. **NOT eligible for bounties** unless they demonstrate smart contract vulnerabilities

### Example: Frontend in Attack Scenarios

**Valid Use:**
```
"A malicious frontend could provide non-existent pool addresses to Router,
causing user transactions to fail and waste gas."
```
→ This is about a **Router smart contract vulnerability**, using frontend as attack vector example.

**Invalid Use:**
```
"The frontend has an XSS vulnerability that allows attackers to steal user
wallet credentials."
```
→ This is a **frontend vulnerability**, NOT in scope for Cantina smart contract audit.

---

## 📋 Scope Summary Table

| Component | In Scope? | Notes |
|-----------|-----------|-------|
| **Smart Contracts** | ✅ YES | Primary focus |
| **Solidity Code** | ✅ YES | mento-core + bold repos |
| **Contract Interactions** | ✅ YES | Cross-contract calls, integrations |
| **Oracle Logic** | ✅ YES | Price feeds, adapters |
| **Math/Economics** | ✅ YES | Fee calculations, rebalancing |
| **Frontend (React/Next.js)** | ❌ NO | Web2, not in scope |
| **Backend APIs** | ❌ NO | Web2, not in scope |
| **Off-chain Systems** | ❌ NO | Infrastructure, not in scope |
| **Subgraph/Indexers** | ❌ NO | Off-chain data, not in scope |
| **Web Services** | ❌ NO | No API endpoints in scope |

---

## 🎯 What to Focus On

### High-Value Targets

Based on the audit work completed, focus on:

1. **FPMM.sol** (Risk Score: 1,456)
   - Rebalancing logic
   - Price calculations
   - Oracle integration
   - Fee mechanisms

2. **Router.sol** (Risk Score: Medium-High)
   - Pool validation
   - Multi-hop swaps
   - Liquidity operations
   - Zap functions

3. **ReserveV2.sol** (Risk Score: 1,916)
   - Reserve management
   - Collateral handling
   - Exchange logic

4. **CDP System (bold/)**
   - Trove operations
   - Liquidation mechanics
   - Stability pool
   - FX price feeds

---

## 💡 Submission Guidelines

### Valid Findings

✅ **Submit if:**
- Smart contract vulnerability
- Logic error in contract code
- Economic exploit in protocol design
- Oracle manipulation
- Access control issues
- Reentrancy, integer overflow, etc.
- User fund loss due to contract bugs

### Invalid Findings

❌ **Do NOT submit if:**
- Frontend/UI vulnerabilities
- API security issues
- Web2 infrastructure problems
- Off-chain service bugs
- Social engineering attacks (unless enable contract exploit)
- Phishing (unless contract enables it)
- Centralization risks (governance assumed trusted)

---

## 📁 Repository Structure Reference

### mento-core/
```
contracts/
├── swap/
│   ├── FPMM.sol                    ✅ IN SCOPE
│   ├── FPMMFactory.sol             ✅ IN SCOPE
│   ├── Router.sol                  ✅ IN SCOPE
│   ├── ReserveV2.sol               ✅ IN SCOPE
│   └── virtual/
│       └── VirtualPoolFactory.sol  ✅ IN SCOPE
├── libraries/
│   └── TradingLimitsV2.sol         ✅ IN SCOPE
├── liquidityStrategies/
│   └── CDPLiquidityStrategy.sol    ✅ IN SCOPE
├── oracles/
│   └── [Oracle adapters]           ✅ IN SCOPE
└── tokens/
    └── [Token contracts]           ✅ IN SCOPE

test/                               ❌ NOT IN SCOPE
scripts/                            ❌ NOT IN SCOPE
```

### bold/
```
contracts/src/
├── ActivePool.sol                  ✅ IN SCOPE
├── BorrowerOperations.sol          ✅ IN SCOPE
├── TroveManager.sol                ✅ IN SCOPE
├── StabilityPool.sol               ✅ IN SCOPE
├── PriceFeeds/
│   └── FXPriceFeed.sol             ✅ IN SCOPE
└── [Other CDP contracts]           ✅ IN SCOPE

frontend/                           ❌ NOT IN SCOPE
```

---

## 🏆 Your Current Findings

### Finding #1: Direction Flip Attack (FPMM.sol)
- **Scope:** ✅ IN SCOPE (smart contract vulnerability)
- **Status:** Valid for submission
- **Severity:** CRITICAL (if confirmed)

### Finding #2: Router Validation Gap (Router.sol)
- **Scope:** ✅ IN SCOPE (smart contract vulnerability)
- **Status:** Valid for submission
- **Severity:** MEDIUM (revised based on EVM atomicity)

**Both findings are valid Cantina submissions** as they are smart contract vulnerabilities in in-scope contracts.

---

## 🔗 References

- **Competition Page:** [Cantina Mento-V3](https://cantina.xyz/competitions/fe8e03b1-f8db-4698-8a21-44b3a862e434)
- **mento-core Repo:** https://github.com/mento-protocol/mento-core
- **bold Repo:** https://github.com/mento-protocol/bold
- **Mento Docs:** https://docs.mento.org

---

## ✅ Final Answer

**Q: Does this security audit contest include web2 part and APIs from Mento V3 side?**

**A: NO - The Cantina competition is SMART CONTRACTS ONLY.**

- ❌ No web2 components
- ❌ No APIs
- ❌ No frontend applications
- ❌ No backend services
- ❌ No off-chain systems

✅ **Only Solidity smart contracts from mento-core and bold repositories are in scope.**

---

*Last updated: December 3, 2025*
*Competition ends: ~14 days remaining*
