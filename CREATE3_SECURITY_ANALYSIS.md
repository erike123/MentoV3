# CREATE3 Deployment & Pool Initialization Security Analysis

**Date:** November 30, 2025
**Scope:** FPMM Pool Deployment via CREATE3
**Risk Level:** 🟡 MEDIUM-HIGH

---

## 🎯 Executive Summary

**Findings:**
- ✅ CREATE3 front-running protection: **SECURE**
- ⚠️ Router pool validation: **INCONSISTENT** (Critical issue)
- ✅ Initialization atomicity: **SECURE**
- ⚠️ Missing factory validation: **MEDIUM** (mitigated by deployment flow)

**Primary Risk:** Router contracts accept precomputed pool addresses without validating pool existence, creating potential for fund loss if factory state is corrupted or if pools don't exist yet.

**Impact:** MEDIUM-HIGH
**Likelihood:** LOW (requires factory compromise or user error)
**Overall Risk:** MEDIUM

---

## 📋 Table of Contents

1. [CREATE3 Deployment Flow](#create3-deployment-flow)
2. [Salt Generation & Address Prediction](#salt-generation--address-prediction)
3. [Front-Running Attack Analysis](#front-running-attack-analysis)
4. [Initialization Security](#initialization-security)
5. [Router Validation Gaps](#router-validation-gaps)
6. [Attack Vectors & Impact](#attack-vectors--impact)
7. [Recommendations](#recommendations)

---

## 🔧 CREATE3 Deployment Flow

### 1. Salt Generation

**Location:** `FPMMFactory.sol:412-421`

```solidity
function _computeProxyAddressAndSalt(address token0, address token1)
  internal view returns (address, bytes32)
{
  // Step 1: Create custom salt from token symbols
  bytes11 customSalt = bytes11(
    uint88(uint256(keccak256(abi.encodePacked(
      IERC20(token0).symbol(),
      IERC20(token1).symbol()
    ))))
  );

  // Step 2: Combine factory address + custom salt
  bytes32 salt = bytes32(abi.encodePacked(address(this), hex"00", customSalt));

  // Step 3: Create guarded salt for permissioned deployment
  bytes32 guardedSalt = _efficientHash({
    a: bytes32(uint256(uint160(address(this)))),
    b: salt
  });

  // Step 4: Compute final CREATE3 address
  address proxyAddress = ICreateX(CREATEX).computeCreate3Address(guardedSalt);
  return (proxyAddress, salt);
}
```

**Salt Components:**
1. **Custom Salt** (11 bytes): `keccak256(tokenA.symbol() + tokenB.symbol())[0:11]`
2. **Factory Address** (20 bytes): Ensures only factory can deploy
3. **Guarded Salt** (32 bytes): Double-hashed for CreateX permissioned deployment

**Security:** ✅ **STRONG** - Factory address inclusion prevents unauthorized deployment

---

### 2. Proxy Deployment

**Location:** `FPMMFactory.sol:365-395`

```solidity
function _deployNewProxy(...) internal returns (address) {
  // Compute expected address
  (address expectedProxyAddress, bytes32 salt) =
    _computeProxyAddressAndSalt(_token0, _token1);

  // Encode initialization call
  bytes memory initData = abi.encodeWithSelector(
    IFPMM.initialize.selector,
    _token0, _token1, _oracleAdapter, _referenceRateFeedID,
    _invertRateFeed, _owner, _params
  );

  // Encode proxy bytecode with init data
  bytes memory proxyBytecode = abi.encodePacked(
    type(FPMMProxy).creationCode,
    abi.encode(_fpmmImplementation, _proxyAdmin, initData)
  );

  // Deploy via CREATE3
  address newProxyAddress = ICreateX(CREATEX).deployCreate3(salt, proxyBytecode);

  // Verify deployed address matches expected
  assert(newProxyAddress == expectedProxyAddress);

  return newProxyAddress;
}
```

**Deployment Steps:**
1. Compute expected address from guarded salt
2. Encode initialization parameters
3. Create proxy bytecode with initialization data
4. Deploy via CreateX.deployCreate3
5. Assert deployed address matches expected
6. Update factory registry

**Security:** ✅ **SECURE** - Atomic deployment with address verification

---

### 3. Factory Registry Update

**Location:** `FPMMFactory.sol:344-347`

```solidity
$.deployedFPMMs[_token0][_token1] = newProxyAddress;
$.deployedFPMMs[_token1][_token0] = newProxyAddress;
$.isPool[newProxyAddress] = true;
$.deployedFPMMAddresses.push(newProxyAddress);
```

**Registry Storage:**
- `deployedFPMMs[tokenA][tokenB]` → pool address (bidirectional)
- `isPool[address]` → boolean flag
- `deployedFPMMAddresses[]` → array of all pools

**Security:** ✅ **GOOD** - Dual mapping for both token orderings

---

## 🔐 Salt Generation & Address Prediction

### Address Prediction Function

**Location:** `FPMMFactory.sol:135-145`

```solidity
function getOrPrecomputeProxyAddress(address token0, address token1)
  public view returns (address)
{
  // First check if pool exists
  address pool = getPool(token0, token1);
  if (pool != address(0)) {
    return pool;
  }

  // Sort tokens
  (token0, token1) = sortTokens(token0, token1);

  // Return precomputed address
  (address precomputedProxyAddress, ) = _computeProxyAddressAndSalt(token0, token1);
  return precomputedProxyAddress;
}
```

**⚠️ CRITICAL ISSUE: This returns precomputed address even if pool doesn't exist!**

**Used by:**
- `Router.sol:61` - poolFor function
- `Router.sol:81` - getReserves
- `Router.sol:194` - addLiquidity
- `Router.sol:212` - removeLiquidity
- `Router.sol:225` - _swap
- `Router.sol:252` - swapExactTokensForTokens
- `Router.sol:276` - zapIn

---

## 🚨 Front-Running Attack Analysis

### Attack Scenario 1: Deploy to Predicted Address Before Factory

**Attack Flow:**
```
1. Attacker observes factory will deploy pool for USDC/EUR
2. Attacker computes precomputed address
3. Attacker tries to deploy malicious contract to that address
4. Factory deployment transaction executes
```

**Result:** ✅ **ATTACK BLOCKED**

**Why it fails:**

CREATE3 address depends on:
```
proxyAddress = keccak256(keccak256(deployer, guardedSalt), nonce)
```

Where:
- `deployer` = msg.sender to CreateX (must be factory)
- `guardedSalt` = includes factory address
- `nonce` = always 1 for CREATE3

**Attacker cannot:**
- Use same salt (contains factory address)
- Use same deployer (not the factory)
- Predict factory's exact CREATE3 address without factory's permission

**Mitigation:** ✅ **FULLY PROTECTED** via guarded salt

---

### Attack Scenario 2: Initialize Pool with Malicious Parameters

**Attack Flow:**
```
1. Factory deploys proxy to address A
2. Attacker front-runs and calls initialize() on address A
3. Pool is initialized with attacker's malicious parameters
```

**Result:** ✅ **ATTACK BLOCKED**

**Why it fails:**

**Location:** `FPMMFactory.sol:387-390`

```solidity
bytes memory initData = abi.encodeWithSelector(IFPMM.initialize.selector, ...);
bytes memory proxyBytecode = abi.encodePacked(
  type(FPMMProxy).creationCode,
  abi.encode(_fpmmImplementation, _proxyAdmin, initData)
);
```

The `initData` is passed to `TransparentUpgradeableProxy` constructor, which calls `initialize()` **atomically** during deployment in the same transaction.

**Timeline:**
1. Transaction starts
2. CREATE3 deploys proxy
3. Proxy constructor calls initialize()
4. Transaction ends

**Attacker cannot:**
- Call initialize before factory (happens in same transaction)
- Call initialize after factory (OpenZeppelin `initializer` modifier prevents re-initialization)

**Mitigation:** ✅ **FULLY PROTECTED** via atomic initialization

---

### ⚠️ Attack Scenario 3: Use Non-Existent Pool Address

**Attack Flow:**
```
1. Pool for USDC/EUR is NOT deployed yet
2. User calls Router.addLiquidity(USDC, EUR, ...)
3. Router calls poolFor(USDC, EUR) → returns precomputed address
4. Router transfers tokens to precomputed address
5. Router calls IFPMM(precomputedAddress).mint()
6. No contract exists at that address → CALL SUCCEEDS SILENTLY (returns empty bytes)
7. User tokens are LOCKED at non-contract address
```

**Result:** 🔴 **ATTACK POSSIBLE**

**Vulnerable Functions:**

#### Router.sol:183-198 - addLiquidity
```solidity
function addLiquidity(...) public returns (...) {
  (amountA, amountB) = _addLiquidity(...);
  address pool = poolFor(tokenA, tokenB, defaultFactory);  // ⚠️ No validation!
  _safeTransferFrom(tokenA, _msgSender(), pool, amountA);  // Sends to precomputed
  _safeTransferFrom(tokenB, _msgSender(), pool, amountB);  // Sends to precomputed
  liquidity = IFPMM(pool).mint(to);                        // Call to non-existent contract
}
```

**Impact:** User funds sent to non-existent pool, permanently locked

#### Router.sol:212-219 - removeLiquidity
```solidity
function removeLiquidity(...) public returns (...) {
  address pool = poolFor(tokenA, tokenB, defaultFactory);  // ⚠️ No validation!
  IERC20(pool).safeTransferFrom(_msgSender(), pool, liquidity);
  (uint256 amount0, uint256 amount1) = IFPMM(pool).burn(to);
  ...
}
```

**Impact:** LP tokens sent to non-existent pool, permanently locked

#### Router.sol:240-256 - swapExactTokensForTokens
```solidity
function swapExactTokensForTokens(...) external returns (...) {
  amounts = getAmountsOut(amountIn, routes);  // ✅ This validates!
  ...
  _safeTransferFrom(
    routes[0].from, _msgSender(),
    poolFor(routes[0].from, routes[0].to, routes[0].factory),  // ⚠️ Re-computes!
    amounts[0]
  );
  _swap(amounts, routes, to);
}
```

**Impact:** Tokens sent to non-existent pool if pool was deleted between validation and transfer

#### Router.sol:81 - getReserves
```solidity
function getReserves(...) public view returns (...) {
  (address token0, ) = sortTokens(tokenA, tokenB);
  (uint256 reserve0, uint256 reserve1, ) =
    IRPool(poolFor(tokenA, tokenB, _factory)).getReserves();  // ⚠️ No validation!
  ...
}
```

**Impact:** Call to non-existent contract returns empty data, misinterpreted as (0, 0, 0)

---

### ✅ Protected Function

#### Router.sol:86-97 - getAmountsOut
```solidity
function getAmountsOut(uint256 amountIn, Route[] memory routes)
  public view returns (uint256[] memory amounts)
{
  ...
  for (uint256 i = 0; i < _length; i++) {
    address factory = routes[i].factory == address(0) ? defaultFactory : routes[i].factory;
    address pool = poolFor(routes[i].from, routes[i].to, factory);
    if (!IRPoolFactory(factory).isPool(pool)) revert PoolDoesNotExist();  // ✅ VALIDATION!
    amounts[i + 1] = IRPool(pool).getAmountOut(amounts[i], routes[i].from);
  }
}
```

**Security:** ✅ **SECURE** - Only function with proper validation

---

## 🔍 Initialization Security

### Initialize Function

**Location:** `FPMM.sol:74-115`

```solidity
function initialize(
  address _token0,
  address _token1,
  address _oracleAdapter,
  address _referenceRateFeedID,
  bool _invertRateFeed,
  address _initialOwner,
  FPMMParams calldata _params
) external initializer {  // ⚠️ Only prevents re-initialization, NOT unauthorized calls
  FPMMStorage storage $ = _getFPMMStorage();

  $.token0 = _token0;
  $.token1 = _token1;

  string memory symbol0 = ERC20Upgradeable(_token0).symbol();
  string memory symbol1 = ERC20Upgradeable(_token1).symbol();

  string memory name_ = string(abi.encodePacked("Mento Fixed Price MM - ", symbol0, "/", symbol1));
  string memory symbol_ = string(abi.encodePacked("FPMM-", symbol0, "/", symbol1));

  __ERC20_init(name_, symbol_);
  __Ownable_init();

  // ... set parameters

  transferOwnership(_initialOwner);  // Ownership transferred to _initialOwner
}
```

**⚠️ MISSING SECURITY:**
- No `msg.sender == factory` check
- No `onlyFactory` modifier
- Anyone could call initialize if they deployed a contract to the address first

**✅ ACTUAL SECURITY:**
- Initialization happens atomically during deployment (proxy constructor)
- Attacker cannot front-run atomic initialization
- `initializer` modifier prevents re-initialization

**Risk Level:** 🟡 MEDIUM
- Protected by deployment flow (atomic init)
- Defense-in-depth missing (no factory check)
- Vulnerable if deployment flow changes

---

## 🎯 Router Validation Gaps

### Validation Comparison Table

| Function | File | Line | Uses poolFor? | Validates isPool? | Risk |
|----------|------|------|---------------|-------------------|------|
| `addLiquidity` | Router.sol | 194 | ✅ Yes | ❌ No | 🔴 HIGH |
| `removeLiquidity` | Router.sol | 212 | ✅ Yes | ❌ No | 🔴 HIGH |
| `swapExactTokensForTokens` | Router.sol | 252 | ✅ Yes | ⚠️ Partial | 🟡 MEDIUM |
| `getAmountsOut` | Router.sol | 94 | ✅ Yes | ✅ Yes | 🟢 SAFE |
| `_swap` | Router.sol | 225, 234 | ✅ Yes | ❌ No | 🔴 HIGH |
| `zapIn` | Router.sol | 276 | ✅ Yes | ❌ No | 🔴 HIGH |
| `_zapSwap` | Router.sol | 297 | ✅ Yes | ⚠️ Reserve check | 🟡 MEDIUM |
| `getReserves` | Router.sol | 81 | ✅ Yes | ❌ No | 🟡 MEDIUM |
| `quoteAddLiquidity` | Router.sol | 107 | ❌ Uses getPool | ✅ Checks != 0 | 🟢 SAFE |
| `quoteRemoveLiquidity` | Router.sol | 137 | ❌ Uses getPool | ✅ Checks != 0 | 🟢 SAFE |

**Pattern Analysis:**
- **View functions:** Generally use `getPool()` which returns `address(0)` if not exists ✅
- **State-changing functions:** Use `poolFor()` which returns precomputed address ❌
- **Only 1 function validates:** `getAmountsOut` checks `isPool()` ✅

---

## 💣 Attack Vectors & Impact

### Vector 1: User Sends Funds to Non-Existent Pool

**Prerequisite:** Pool for tokenA/tokenB not deployed yet

**Attack Steps:**
```
1. User calls Router.addLiquidity(tokenA, tokenB, 1000, 1000, ...)
2. Router computes precomputedAddress = 0xABCD...
3. Router transfers 1000 tokenA to 0xABCD (non-existent contract)
4. Router transfers 1000 tokenB to 0xABCD (non-existent contract)
5. Router calls IFPMM(0xABCD).mint(user)
   - Call succeeds (returns empty bytes)
   - No mint actually happens
6. User tokens LOCKED at 0xABCD forever
```

**Impact:**
- **Severity:** HIGH
- **Likelihood:** LOW (requires user error or race condition)
- **Funds at Risk:** All tokens sent to Router
- **Recoverability:** NONE (tokens sent to non-contract address)

**Mitigation:** Add validation before token transfers

---

### Vector 2: Pool Deleted from Registry (Governance Attack)

**Prerequisite:** Malicious governance or factory compromise

**Attack Steps:**
```
1. Attacker gains governance control of FPMMFactory
2. Attacker modifies storage: $.isPool[legitimatePool] = false
3. User calls Router.addLiquidity for legitimate pool
4. poolFor returns legitimate address (still exists on chain)
5. getPool returns address(0) (deleted from registry)
6. getOrPrecomputeProxyAddress returns RE-COMPUTED address (different!)
7. Tokens sent to new precomputed address (no pool there)
8. Funds locked
```

**Impact:**
- **Severity:** CRITICAL
- **Likelihood:** VERY LOW (requires governance attack)
- **Funds at Risk:** All Router interactions
- **Recoverability:** NONE

**Mitigation:** Immutable pool registry or validation against on-chain bytecode

---

### Vector 3: Factory Upgrade Bug

**Prerequisite:** Factory upgrade changes salt computation

**Attack Steps:**
```
1. Factory V1 deploys pool at address A (using salt formula 1)
2. Factory upgraded to V2 (new salt formula)
3. User calls Router.addLiquidity for same token pair
4. poolFor computes NEW address B (different salt formula)
5. Tokens sent to address B (no pool exists)
6. Funds locked
```

**Impact:**
- **Severity:** HIGH
- **Likelihood:** LOW (requires upgrade bug)
- **Funds at Risk:** All users after upgrade
- **Recoverability:** NONE

**Mitigation:** Make salt computation immutable or validate with getPool first

---

### Vector 4: Race Condition in swapExactTokensForTokens

**Prerequisite:** Pool exists during `getAmountsOut` but deleted before transfer

**Attack Steps:**
```
1. User calls swapExactTokensForTokens
2. getAmountsOut validates pool exists ✅
3. [RACE WINDOW] Governance deletes pool from registry
4. poolFor re-computes address (now returns precomputed, not actual)
5. Tokens sent to wrong address
6. Funds locked
```

**Impact:**
- **Severity:** MEDIUM
- **Likelihood:** VERY LOW (requires precise timing + governance attack)
- **Funds at Risk:** Single transaction
- **Recoverability:** NONE

**Mitigation:** Cache validated pool address, reuse it

---

## 🛡️ Recommendations

### Priority 1: CRITICAL - Add Pool Validation to Router

**File:** `Router.sol`

**Current Issue:** Functions use `poolFor` without validating pool exists

**Recommendation:** Add validation before all state-changing operations

```solidity
// Add internal helper
function _getValidatedPool(address tokenA, address tokenB, address factory)
  internal view returns (address pool)
{
  pool = IRPoolFactory(factory).getOrPrecomputeProxyAddress(tokenA, tokenB);
  if (!IRPoolFactory(factory).isPool(pool)) revert PoolDoesNotExist();
}

// Update addLiquidity
function addLiquidity(...) public returns (...) {
  (amountA, amountB) = _addLiquidity(...);
  address pool = _getValidatedPool(tokenA, tokenB, defaultFactory);  // ✅ Validated
  _safeTransferFrom(tokenA, _msgSender(), pool, amountA);
  _safeTransferFrom(tokenB, _msgSender(), pool, amountB);
  liquidity = IFPMM(pool).mint(to);
}

// Update removeLiquidity
function removeLiquidity(...) public returns (...) {
  address pool = _getValidatedPool(tokenA, tokenB, defaultFactory);  // ✅ Validated
  IERC20(pool).safeTransferFrom(_msgSender(), pool, liquidity);
  (uint256 amount0, uint256 amount1) = IFPMM(pool).burn(to);
  ...
}

// Update _swap
function _swap(...) internal {
  for (uint256 i = 0; i < _length; i++) {
    address factory = routes[i].factory == address(0) ? defaultFactory : routes[i].factory;
    address pool = _getValidatedPool(routes[i].from, routes[i].to, factory);  // ✅ Validated
    ...
    IRPool(pool).swap(amount0Out, amount1Out, to, new bytes(0));
  }
}

// Update zapIn
function zapIn(...) external payable returns (uint256 liquidity) {
  ...
  address pool = _getValidatedPool(zapInPool.tokenA, zapInPool.tokenB, zapInPool.factory);  // ✅ Validated
  liquidity = IFPMM(pool).mint(to);
  ...
}
```

**Impact:** Prevents all non-existent pool attack vectors

---

### Priority 2: HIGH - Add Factory Validation to Initialize

**File:** `FPMM.sol`

**Current Issue:** `initialize` has no factory check (mitigated by atomic deployment)

**Recommendation:** Add defense-in-depth factory validation

**Option A: Strict Factory Check**
```solidity
function initialize(
  address _token0,
  address _token1,
  address _oracleAdapter,
  address _referenceRateFeedID,
  bool _invertRateFeed,
  address _initialOwner,
  address _factory,  // ✅ Add factory parameter
  FPMMParams calldata _params
) external initializer {
  FPMMStorage storage $ = _getFPMMStorage();

  // ✅ Validate caller is the expected factory
  if (msg.sender != _factory) revert UnauthorizedInitializer();

  $.token0 = _token0;
  $.token1 = _token1;
  $.factory = _factory;  // Store factory address
  ...
}
```

**Option B: Factory Registry Check**
```solidity
function initialize(..., address _factoryRegistry, ...) external initializer {
  // ✅ Validate caller is approved factory
  if (!IFactoryRegistry(_factoryRegistry).isPoolFactoryApproved(msg.sender)) {
    revert UnauthorizedFactory();
  }
  ...
}
```

**Impact:** Prevents initialization by unauthorized callers if deployment flow changes

---

### Priority 3: MEDIUM - Cache Validated Pool in swapExactTokensForTokens

**File:** `Router.sol:240-256`

**Current Issue:** Pool validated in `getAmountsOut` but recomputed in transfer

**Recommendation:** Cache validated pool address

```solidity
function swapExactTokensForTokens(...) external returns (...) {
  // Validate and get amounts
  (amounts, address[] memory validatedPools) = _getAmountsOutWithPools(amountIn, routes);
  if (amounts[amounts.length - 1] < amountOutMin) revert InsufficientOutputAmount();

  // Use cached validated pool
  _safeTransferFrom(routes[0].from, _msgSender(), validatedPools[0], amounts[0]);
  _swapWithValidatedPools(amounts, routes, validatedPools, to);
}

function _getAmountsOutWithPools(uint256 amountIn, Route[] memory routes)
  internal view returns (uint256[] memory amounts, address[] memory pools)
{
  amounts = new uint256[](routes.length + 1);
  pools = new address[](routes.length);
  amounts[0] = amountIn;

  for (uint256 i = 0; i < routes.length; i++) {
    address factory = routes[i].factory == address(0) ? defaultFactory : routes[i].factory;
    address pool = poolFor(routes[i].from, routes[i].to, factory);
    if (!IRPoolFactory(factory).isPool(pool)) revert PoolDoesNotExist();

    pools[i] = pool;  // ✅ Cache validated pool
    amounts[i + 1] = IRPool(pool).getAmountOut(amounts[i], routes[i].from);
  }
}
```

**Impact:** Prevents race condition between validation and usage

---

### Priority 4: LOW - Document getOrPrecomputeProxyAddress Behavior

**File:** `FPMMFactory.sol`

**Current Issue:** Function name doesn't indicate it returns non-existent addresses

**Recommendation:** Add clear documentation

```solidity
/**
 * @notice Returns pool address if it exists, otherwise returns precomputed address
 * @dev ⚠️ WARNING: This function returns an address even if no pool exists at that location.
 *      Always validate with isPool() before sending funds to the returned address.
 * @param token0 First token address
 * @param token1 Second token address
 * @return Pool address (may not exist on-chain)
 */
function getOrPrecomputeProxyAddress(address token0, address token1)
  public view returns (address)
{
  ...
}
```

**Impact:** Prevents developer misuse

---

### Priority 5: INFO - Consider Bytecode Validation

**File:** `Router.sol` or `FPMMFactory.sol`

**Current Issue:** `isPool` only checks boolean flag, not on-chain bytecode

**Recommendation:** Add bytecode hash validation

```solidity
function isPool(address pool) public view returns (bool) {
  FPMMFactoryStorage storage $ = _getFPMMStorage();

  // Check registry
  if (!$.isPool[pool]) return false;

  // ✅ Verify expected bytecode exists
  bytes32 expectedCodeHash = keccak256(
    abi.encodePacked(type(FPMMProxy).creationCode, ...)
  );

  bytes32 actualCodeHash;
  assembly {
    actualCodeHash := extcodehash(pool)
  }

  return actualCodeHash == expectedCodeHash || actualCodeHash == proxyRuntimeCodeHash;
}
```

**Note:** Challenging because proxy bytecode varies by init params

**Impact:** Defense-in-depth against registry corruption

---

## 📊 Risk Summary

### Overall Assessment

| Category | Rating | Justification |
|----------|--------|---------------|
| **CREATE3 Security** | 🟢 LOW | Guarded salt prevents front-running |
| **Initialization** | 🟡 MEDIUM | Atomic init protects, but no factory check |
| **Router Validation** | 🔴 HIGH | Missing validation in 6/10 functions |
| **Attack Likelihood** | 🟡 LOW | Requires user error or governance attack |
| **Attack Impact** | 🔴 HIGH | Permanent fund loss if exploited |
| **Overall Risk** | 🟡 MEDIUM | Low probability, high impact |

---

## 🔍 Code Reference Summary

### Key Files Analyzed

**Factory & Deployment:**
- `FPMMFactory.sol:412-421` - Salt generation with factory address
- `FPMMFactory.sol:365-395` - CREATE3 deployment with atomic init
- `FPMMFactory.sol:135-145` - getOrPrecomputeProxyAddress (returns precomputed!)
- `FPMMFactory.sol:344-347` - Registry update

**Initialization:**
- `FPMM.sol:74-115` - Initialize function (no factory check)
- `FPMMProxy.sol:7-13` - TransparentUpgradeableProxy wrapper

**Router (Vulnerable):**
- `Router.sol:56-62` - poolFor (returns precomputed)
- `Router.sol:81` - getReserves (no validation)
- `Router.sol:183-198` - addLiquidity ❌ NO VALIDATION
- `Router.sol:203-219` - removeLiquidity ❌ NO VALIDATION
- `Router.sol:223-238` - _swap ❌ NO VALIDATION
- `Router.sol:240-256` - swapExactTokensForTokens ⚠️ PARTIAL
- `Router.sol:259-283` - zapIn ❌ NO VALIDATION
- `Router.sol:86-97` - getAmountsOut ✅ VALIDATES

**CreateX Library:**
- `ICreateX.sol:118` - deployCreate3 interface
- `ICreateX.sol:150` - computeCreate3Address

---

## 🎯 Conclusion

**CREATE3 deployment is SECURE** with proper front-running protection via guarded salts.

**Initialization is SECURE** via atomic deployment in proxy constructor.

**Router validation is VULNERABLE** with 60% of functions lacking pool existence checks.

**Primary Risk:** Users sending funds to non-existent pools via Router functions.

**Recommended Action:**
1. **CRITICAL:** Add `isPool` validation to all Router state-changing functions
2. **HIGH:** Add factory validation to `FPMM.initialize` for defense-in-depth
3. **MEDIUM:** Cache validated pools in `swapExactTokensForTokens`
4. **LOW:** Document `getOrPrecomputeProxyAddress` risks clearly

**Timeline:**
- Deploy Priority 1 fixes before mainnet launch
- Implement Priority 2-3 in next release
- Priority 4-5 for documentation and future hardening

---

*Analysis completed: November 30, 2025*
*Next: Create interactive HTML threat model*
