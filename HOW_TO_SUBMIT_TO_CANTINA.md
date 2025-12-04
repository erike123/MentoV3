# 🎯 How to Submit to Cantina

## 📁 Files Ready for Submission

```
✅ CANTINA_SUBMISSION_1.md - Direction Flip Attack
✅ CANTINA_SUBMISSION_2.md - Router Validation Gap
```

Both reports are **production-ready** and optimized for Cantina's format.

---

## 🚀 Submission Order

### Submit in this order:
1. **FIRST:** CANTINA_SUBMISSION_1.md (Direction Flip)
   - Reason: Immediately exploitable, economic attack

2. **SECOND:** CANTINA_SUBMISSION_2.md (Router Validation)
   - Reason: User protection critical issue

---

## 📋 Cantina Submission Format

### For Each Finding, Copy These Sections:

#### 1. Title
```
From report first line (the # heading)
Example: "[CRITICAL] FPMM Rebalance Allows Price Direction Flip..."
```

#### 2. Summary
```
Copy the "Summary" section
Keep it to 2-3 sentences
```

#### 3. Severity
```
CRITICAL (both findings)
```

#### 4. Vulnerability Details
```
Copy entire "Vulnerability Details" section including:
- Location
- Vulnerable Code
- Root Cause
- Specification Violation (for Finding #1)
- Safe vs Unsafe comparison (for Finding #2)
```

#### 5. Impact
```
Copy "Impact" section
Include financial calculations
```

#### 6. Proof of Concept
```
Copy entire "Proof of Concept" section:
- Attack Steps OR Attack Scenario
- Foundry Test
- Expected Output
```

#### 7. Recommendation
```
Copy "Recommended Fix" section
Include code diff
```

#### 8. References
```
Copy "References" section
File paths and line numbers
```

---

## 💡 Cantina-Specific Tips

### 1. Title Format
- Start with severity: `[CRITICAL]`
- Be specific and descriptive
- Keep under 100 characters

### 2. Code Blocks
- Use triple backticks: ```solidity
- Label language: ```solidity or ```javascript
- Keep code snippets focused (under 50 lines)

### 3. Impact Section
- **Lead with numbers**: "$14.3M annual loss"
- Use bullet points for clarity
- Include "Severity: CRITICAL" explicitly

### 4. Proof of Concept
- Must be **runnable** or clearly demonstrate the issue
- Include setup steps
- Show expected vs actual output

### 5. Recommendations
- Provide **exact code fix**
- Use diff format when helpful
- Explain why your fix works

---

## 📝 Copy-Paste Template

For easy submission, use this structure:

```markdown
# [Paste Title Here]

## Summary
[Paste summary - 2-3 sentences]

## Vulnerability Details

### Location
[File and line numbers]

### Vulnerable Code
```solidity
[Code snippet]
```

### Root Cause
[Explanation]

## Impact

### Severity: CRITICAL

[Impact details with numbers]

## Proof of Concept

[Attack steps or scenario]

### Test
```solidity
[Foundry test]
```

### Expected Output
```
[What happens]
```

## Recommended Fix

```solidity
[Code fix with diff]
```

## References
- File: [path]
- Lines: [numbers]
- Commit: 78fc103fab67e798258621e04176e25561b6f093
```

---

## ✅ Pre-Submission Checklist

### For CANTINA_SUBMISSION_1.md (Direction Flip):
- [ ] Title starts with [CRITICAL]
- [ ] Summary mentions "$14.3M annual loss"
- [ ] Vulnerable code shows lines 788-791
- [ ] Whitepaper Invariant C2 violation explained
- [ ] Foundry test included
- [ ] Fix option 1 (strict enforcement) recommended
- [ ] Commit hash included

### For CANTINA_SUBMISSION_2.md (Router Validation):
- [ ] Title starts with [CRITICAL]
- [ ] Summary mentions "permanent and irrecoverable"
- [ ] All 6 vulnerable functions listed
- [ ] Comparison with safe function (getAmountsOut)
- [ ] User typo scenario explained
- [ ] Foundry test included
- [ ] Validation helper function provided
- [ ] Commit hash included

---

## 🎨 Formatting Best Practices

### Use Tables for Comparison
```markdown
| Function | Has Validation? | Risk |
|----------|----------------|------|
| addLiquidity | ❌ NO | CRITICAL |
```

### Use Checkmarks for Status
```markdown
✅ Safe
❌ Vulnerable
⚠️ Partial
```

### Use Code Diffs
```diff
+ _validatePool(pool, factory); // ✅ ADD THIS
```

### Use Inline Code
```markdown
The `_rebalanceCheck()` function at line `788-791`...
```

---

## 🔍 What Cantina Judges Look For

### 1. Clear Impact
- ✅ "Results in $14.3M annual loss"
- ❌ "This is bad and causes problems"

### 2. Precise Location
- ✅ "contracts/swap/FPMM.sol lines 788-791"
- ❌ "In the FPMM contract somewhere"

### 3. Runnable PoC
- ✅ Complete Foundry test with setup
- ❌ "Just do X and it will break"

### 4. Practical Fix
- ✅ Exact code patch with explanation
- ❌ "You should fix this somehow"

### 5. Professional Tone
- ✅ Technical, precise, objective
- ❌ Dramatic, vague, or promotional

---

## 📤 Actual Submission Steps

### Step 1: Go to Cantina Competition Page
Navigate to the MentoV3 competition

### Step 2: Click "Submit Finding"

### Step 3: Fill in Form

**Title:**
```
Copy from report (the # heading without the #)
```

**Severity:**
```
Select: Critical
```

**Description:**
```
Paste entire report content OR use sections as labeled in Cantina's form:
- Summary → "Summary" field
- Vulnerability Details → "Details" field
- Impact → "Impact" field
- PoC → "Proof of Concept" field
- Fix → "Recommendation" field
```

### Step 4: Add Code References

If Cantina has a separate field for affected files:
```
Finding #1:
- contracts/swap/FPMM.sol (lines 788-791)

Finding #2:
- contracts/swap/router/Router.sol (lines 183-198, 203-219, 223-238, 259-279)
```

### Step 5: Review and Submit

Double-check:
- [ ] All code blocks render correctly
- [ ] Tables display properly
- [ ] Links work (if any)
- [ ] No markdown formatting errors
- [ ] Severity is set to CRITICAL

### Step 6: Submit!

---

## 💰 Expected Severity Ratings

Both findings should be rated **CRITICAL** because:

### Finding #1 (Direction Flip):
- ✅ Direct economic loss ($14.3M/year)
- ✅ Immediately exploitable
- ✅ Repeatable attack
- ✅ No permissions needed
- ✅ Violates formal spec

### Finding #2 (Router Validation):
- ✅ Permanent fund loss
- ✅ Zero recoverability
- ✅ Affects all Router users
- ✅ High likelihood (user errors)
- ✅ User protection failure

---

## 🏆 Maximizing Impact

### Do:
- ✅ Lead with financial impact numbers
- ✅ Provide complete PoCs
- ✅ Show exact code locations
- ✅ Explain clearly and concisely
- ✅ Offer practical fixes

### Don't:
- ❌ Exaggerate severity
- ❌ Include unrelated issues
- ❌ Submit duplicate findings
- ❌ Leave out key details
- ❌ Forget to test your PoC

---

## 📊 Expected Outcomes

### Best Case:
- Both findings accepted as CRITICAL
- High bounty payout
- Recognition for quality research

### Likely Case:
- Both accepted (CRITICAL severity)
- Team patches before production
- You prevent major exploits

### Minimum Expected:
- Findings acknowledged
- Patches implemented
- Security improved

---

## 🆘 If You Need Help

### Common Issues:

**"My code blocks aren't rendering"**
- Use ```solidity not just ```
- Check for unclosed backticks
- Ensure proper newlines

**"Cantina says severity is too high"**
- Our analysis is solid for both being CRITICAL
- Reference the impact calculations
- Stand by your assessment

**"They want more details"**
- Reference the full reports (CANTINA_REPORT_1 and CANTINA_REPORT_2)
- Provide additional context from those files
- Run the PoC tests and share results

---

## ✨ Final Tips

1. **Be confident** - Both findings are legitimate CRITICAL issues
2. **Be professional** - Technical tone, precise language
3. **Be complete** - All sections filled out thoroughly
4. **Be responsive** - Answer judge questions quickly
5. **Be patient** - Quality review takes time

---

## 🎯 You're Ready!

Your reports are **Cantina-optimized** and **submission-ready**.

**Good luck! 🚀**

---

**Files to submit:**
- `CANTINA_SUBMISSION_1.md` ← Submit FIRST
- `CANTINA_SUBMISSION_2.md` ← Submit SECOND

**Backup/reference files:**
- `CANTINA_REPORT_1_DIRECTION_FLIP.md` (detailed version)
- `CANTINA_REPORT_2_ROUTER_VALIDATION.md` (detailed version)
- All HTML visualizations for your own reference
