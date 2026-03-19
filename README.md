# SpanProof

SpanProof is a Clarity smart contract deployed on the Stacks blockchain that provides an on-chain evaluation framework for cross-chain bridge operators. It produces a transparent, tamper-resistant composite score for each registered operator based on three critical dimensions: security audit cadence, total value locked (TVL) handling, and exploit-response track records. Scores are recalculated automatically on every state-changing event, giving integrators and users a live, auditable signal of operator trustworthiness.

---

## Table of Contents

- [Features](#features)
- [Scoring Model](#scoring-model)
- [Error Codes](#error-codes)
- [Contract Functions](#contract-functions)
  - [Admin Functions](#admin-functions)
  - [Operator Registration](#operator-registration)
  - [TVL Updates](#tvl-updates)
  - [Audit Submission](#audit-submission)
  - [Exploit Lifecycle](#exploit-lifecycle)
  - [Manual Score Override](#manual-score-override)
  - [Read-Only Functions](#read-only-functions)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [License](#license)

---

## Features

- **Permissioned reviewer system** - The contract owner designates trusted reviewer addresses that are allowed to submit audits, report exploits, register operators, and update TVL data.
- **Automated composite scoring** - Every write operation that changes operator state triggers an immediate recalculation of the three sub-scores and the weighted composite score.
- **Audit cadence tracking** - The contract records the Stacks block height of every submitted audit and uses the elapsed blocks since the previous audit to grade how frequently an operator undergoes third-party review.
- **Audit quality grading** - Critical and high-severity findings reduce the audit quality score; resolving all findings before submission earns a bonus.
- **TVL tier scoring** - Operators are rewarded for managing higher TVL, maintaining TVL retention relative to their historical peak, and avoiding exploit-related losses.
- **Exploit lifecycle management** - Exploits progress through three stages — reported, responded, and resolved — with each stage updating the operator's exploit-response score in real time.
- **Letter grade conversion** - Any composite score can be converted to a letter grade (A through F) via a read-only function.
- **Score simulation** - Callers can simulate a composite score from arbitrary sub-scores without modifying state, useful for front-end previews and what-if analysis.
- **Owner override** - The contract owner can manually adjust individual sub-scores when off-chain evidence (legal settlements, post-mortems, regulatory attestations) warrants a correction.

---

## Scoring Model

### Composite Score

The composite score is a weighted average of three sub-scores, each on a 0–100 scale.

| Dimension | Weight |
|---|---|
| Audit Cadence | 35% |
| TVL Handling | 30% |
| Exploit Response | 35% |

### Audit Cadence Thresholds

Cadence is measured in Stacks blocks elapsed since the operator's previous audit. The block time target is approximately 10 minutes.

| Elapsed Blocks | Approximate Period | Cadence Score |
|---|---|---|
| <= 13,140 | ~3 months | 100 |
| <= 26,280 | ~6 months | 75 |
| <= 52,560 | ~1 year | 40 |
| > 52,560 | Over 1 year | 10 |
| No prior audit | N/A | 0 |

The final audit sub-score blends cadence (60%) with quality (40%). Quality starts at 90 and deducts 15 points per critical finding and 7 points per high finding, with a 10-point bonus if all findings are resolved.

### TVL Tier Scoring

| Current TVL (micro-STX equivalent) | Base Score |
|---|---|
| >= 100,000,000 units | 90 |
| >= 10,000,000 units | 75 |
| >= 1,000,000 units | 55 |
| < 1,000,000 units | 30 |

The base score is further adjusted by a retention factor (current TVL / peak TVL) and penalized by 5 points per recorded exploit incident.

### Exploit Response Thresholds

| Response Time (blocks) | Approximate Period | Speed Score |
|---|---|---|
| <= 144 | ~24 hours | 100 |
| <= 432 | ~72 hours | 70 |
| <= 1,008 | ~1 week | 40 |
| > 1,008 | Over 1 week | 10 |
| No exploits | N/A | 100 |

Each currently open (unresolved) exploit applies a 20-point penalty to the speed score.

### Letter Grades

| Composite Score | Grade |
|---|---|
| >= 90 | A |
| >= 75 | B |
| >= 60 | C |
| >= 40 | D |
| < 40 | F |

---

## Error Codes

| Constant | Code | Description |
|---|---|---|
| `ERR-NOT-AUTHORIZED` | u100 | Caller is not the contract owner or an active reviewer |
| `ERR-ALREADY-REGISTERED` | u101 | Operator or reviewer already exists in the registry |
| `ERR-NOT-REGISTERED` | u102 | Operator has not been registered |
| `ERR-INVALID-SCORE` | u103 | A manually supplied score exceeds 100 |
| `ERR-INVALID-PARAM` | u104 | A required string is empty or finding counts are inconsistent |
| `ERR-AUDIT-NOT-FOUND` | u105 | No audit record exists for the given audit ID |
| `ERR-EXPLOIT-NOT-FOUND` | u106 | No exploit record exists for the given exploit ID |
| `ERR-ALREADY-RESOLVED` | u107 | Exploit has already been responded to or resolved |
| `ERR-NOT-REVIEWER` | u108 | Target principal is not in the reviewer map |
| `ERR-DUPLICATE-AUDIT` | u109 | Reserved for duplicate audit detection |

---

## Contract Functions

### Admin Functions

#### `add-reviewer`

```
(add-reviewer (reviewer principal)) -> (response bool uint)
```

Registers a new trusted reviewer. Only the contract owner may call this function. The reviewer is immediately active upon registration and the current Stacks block height is stored as the activation timestamp.

| Parameter | Type | Description |
|---|---|---|
| `reviewer` | `principal` | The Stacks address to grant reviewer privileges |

Returns `(ok true)` on success. Fails with `ERR-NOT-AUTHORIZED` if the caller is not the owner, or `ERR-ALREADY-REGISTERED` if the address is already in the reviewer map.

---

#### `remove-reviewer`

```
(remove-reviewer (reviewer principal)) -> (response bool uint)
```

Deactivates an existing reviewer, preventing them from submitting further evaluations. The reviewer record is retained in the map with `active` set to `false`. Only the contract owner may call this function.

| Parameter | Type | Description |
|---|---|---|
| `reviewer` | `principal` | The Stacks address to deactivate |

Returns `(ok true)` on success. Fails with `ERR-NOT-AUTHORIZED` if the caller is not the owner, or `ERR-NOT-REVIEWER` if the address does not exist in the reviewer map.

---

### Operator Registration

#### `register-operator`

```
(register-operator (operator principal) (name (string-ascii 64))) -> (response bool uint)
```

Adds a bridge operator to the registry. The operator is initialized with zeroed scores for audit and TVL dimensions, a perfect exploit score of 100 (no exploits on record), and a composite score of 0 (audit and TVL have not yet been evaluated). May be called by the contract owner or any active reviewer.

| Parameter | Type | Description |
|---|---|---|
| `operator` | `principal` | The Stacks address identifying the bridge operator |
| `name` | `string-ascii 64` | Human-readable operator name, must be non-empty |

Returns `(ok true)` on success. Fails with `ERR-NOT-AUTHORIZED`, `ERR-ALREADY-REGISTERED`, or `ERR-INVALID-PARAM` if the name is an empty string.

---

#### `deactivate-operator`

```
(deactivate-operator (operator principal)) -> (response bool uint)
```

Marks a registered operator as inactive. Historical score data is preserved. Only the contract owner may call this function.

| Parameter | Type | Description |
|---|---|---|
| `operator` | `principal` | The operator address to deactivate |

Returns `(ok true)` on success. Fails with `ERR-NOT-AUTHORIZED` or `ERR-NOT-REGISTERED`.

---

### TVL Updates

#### `update-tvl`

```
(update-tvl (operator principal) (new-tvl uint)) -> (response bool uint)
```

Updates the operator's current TVL. If the new value exceeds the historical peak, the peak is updated. The TVL sub-score and composite score are recalculated immediately. May be called by the contract owner or any active reviewer.

| Parameter | Type | Description |
|---|---|---|
| `operator` | `principal` | The operator whose TVL is being updated |
| `new-tvl` | `uint` | Current TVL expressed in micro-STX equivalent units (6 decimal places) |

Returns `(ok true)` on success. Fails with `ERR-NOT-AUTHORIZED` or `ERR-NOT-REGISTERED`.

---

### Audit Submission

#### `submit-audit`

```
(submit-audit
  (operator principal)
  (auditor-name (string-ascii 64))
  (audit-firm (string-ascii 64))
  (findings-count uint)
  (critical-count uint)
  (high-count uint)
  (medium-count uint)
  (low-count uint)
  (all-resolved bool)) -> (response uint uint)
```

Records a completed security audit for an operator. The contract validates that the total of categorized findings does not exceed `findings-count`, then calculates a blended audit sub-score from the elapsed blocks since the last audit (cadence, 60%) and finding severity (quality, 40%). The composite score is recalculated. The `operator-last-audit` map is updated to point to this new audit record. May be called by the contract owner or any active reviewer.

| Parameter | Type | Description |
|---|---|---|
| `operator` | `principal` | The operator being audited |
| `auditor-name` | `string-ascii 64` | Name of the lead auditor, must be non-empty |
| `audit-firm` | `string-ascii 64` | Name of the auditing firm |
| `findings-count` | `uint` | Total number of findings across all severity levels |
| `critical-count` | `uint` | Number of critical-severity findings |
| `high-count` | `uint` | Number of high-severity findings |
| `medium-count` | `uint` | Number of medium-severity findings |
| `low-count` | `uint` | Number of low-severity findings |
| `all-resolved` | `bool` | Whether every finding was remediated before audit submission |

Returns `(ok audit-id)` where `audit-id` is the auto-incremented identifier assigned to this record. Fails with `ERR-NOT-AUTHORIZED`, `ERR-NOT-REGISTERED`, or `ERR-INVALID-PARAM`.

---

### Exploit Lifecycle

#### `report-exploit`

```
(report-exploit
  (operator principal)
  (description (string-ascii 256))
  (amount-lost uint)) -> (response uint uint)
```

Opens a new exploit incident record for an operator. The operator's open-exploit and total-exploit counters are incremented, and the exploit sub-score and composite score are immediately recalculated to reflect the unresolved incident. May be called by the contract owner or any active reviewer.

| Parameter | Type | Description |
|---|---|---|
| `operator` | `principal` | The operator affected by the exploit |
| `description` | `string-ascii 256` | Brief description of the incident, must be non-empty |
| `amount-lost` | `uint` | Value lost in the exploit in micro-STX equivalent units |

Returns `(ok exploit-id)` where `exploit-id` is the auto-incremented identifier for this incident. Fails with `ERR-NOT-AUTHORIZED`, `ERR-NOT-REGISTERED`, or `ERR-INVALID-PARAM`.

---

#### `record-exploit-response`

```
(record-exploit-response (exploit-id uint)) -> (response uint uint)
```

Records that the operator has publicly acknowledged and begun mitigating an exploit. The number of blocks elapsed since the exploit was reported is stored as `response-blocks` and used to calculate the response speed score. This function can only be called once per exploit. May be called by the contract owner or any active reviewer.

| Parameter | Type | Description |
|---|---|---|
| `exploit-id` | `uint` | The identifier of the exploit incident to update |

Returns `(ok response-blocks)`, the number of Stacks blocks elapsed between reporting and response. Fails with `ERR-NOT-AUTHORIZED`, `ERR-EXPLOIT-NOT-FOUND`, `ERR-ALREADY-RESOLVED`, or `ERR-NOT-REGISTERED`.

---

#### `resolve-exploit`

```
(resolve-exploit (exploit-id uint)) -> (response uint uint)
```

Marks an exploit as fully resolved, decrementing the operator's open-exploit counter. The exploit-response score and composite score are recalculated using the stored `response-blocks` value and the updated open count. This function can only be called once per exploit. May be called by the contract owner or any active reviewer.

| Parameter | Type | Description |
|---|---|---|
| `exploit-id` | `uint` | The identifier of the exploit incident to resolve |

Returns `(ok resolve-blocks)`, the total number of Stacks blocks elapsed from report to full resolution. Fails with `ERR-NOT-AUTHORIZED`, `ERR-EXPLOIT-NOT-FOUND`, `ERR-ALREADY-RESOLVED`, or `ERR-NOT-REGISTERED`.

---

### Manual Score Override

#### `override-scores`

```
(override-scores
  (operator principal)
  (audit-score uint)
  (tvl-score uint)
  (expl-score uint)) -> (response uint uint)
```

Allows the contract owner to manually set all three sub-scores for an operator, bypassing algorithmic calculation. This is intended for situations where off-chain evidence (independent post-mortems, regulatory audits, legal judgments) justifies a correction. The composite score is recalculated from the supplied values. Only the contract owner may call this function.

| Parameter | Type | Description |
|---|---|---|
| `operator` | `principal` | The operator whose scores are being overridden |
| `audit-score` | `uint` | New audit cadence/quality sub-score (0–100) |
| `tvl-score` | `uint` | New TVL handling sub-score (0–100) |
| `expl-score` | `uint` | New exploit-response sub-score (0–100) |

Returns `(ok composite-score)` where `composite-score` is the newly calculated weighted composite. Fails with `ERR-NOT-AUTHORIZED`, `ERR-NOT-REGISTERED`, or `ERR-INVALID-SCORE` if any supplied score exceeds 100.

---

### Read-Only Functions

#### `get-operator`

```
(get-operator (operator principal)) -> (optional {...})
```

Returns the full operator data map entry, including all scores, TVL values, counters, and timestamps, or `none` if the operator is not registered.

---

#### `get-composite-score`

```
(get-composite-score (operator principal)) -> (response uint uint)
```

Returns `(ok composite-score)` for the given operator, or `ERR-NOT-REGISTERED` if not found.

---

#### `get-score-breakdown`

```
(get-score-breakdown (operator principal)) -> (response {...} uint)
```

Returns a structured breakdown containing `audit-score`, `tvl-score`, `exploit-score`, `composite-score`, `total-audits`, `total-exploits`, and `open-exploits`. Fails with `ERR-NOT-REGISTERED`.

---

#### `get-audit`

```
(get-audit (audit-id uint)) -> (optional {...})
```

Returns the full audit record for the given ID, or `none` if not found. Fields include operator, auditor name, firm, all finding counts, resolution status, submission block, and submitter principal.

---

#### `get-exploit`

```
(get-exploit (exploit-id uint)) -> (optional {...})
```

Returns the full exploit record for the given ID, or `none` if not found. Fields include operator, description, amount lost, report/response/resolution blocks, status flags, and the reporting principal.

---

#### `get-last-audit-info`

```
(get-last-audit-info (operator principal)) -> (optional { audit-id: uint, audit-block: uint })
```

Returns the ID and submission block height of the most recent audit for the given operator, or `none` if no audit has been submitted.

---

#### `is-reviewer`

```
(is-reviewer (addr principal)) -> bool
```

Returns `true` if the given address is an active reviewer, `false` otherwise.

---

#### `get-total-operators`

```
(get-total-operators) -> uint
```

Returns the total number of operators that have been registered since contract deployment.

---

#### `get-next-audit-id`

```
(get-next-audit-id) -> uint
```

Returns the ID that will be assigned to the next submitted audit. Useful for front-end indexing without requiring a prior write.

---

#### `get-next-exploit-id`

```
(get-next-exploit-id) -> uint
```

Returns the ID that will be assigned to the next reported exploit.

---

#### `simulate-composite`

```
(simulate-composite (a-score uint) (t-score uint) (e-score uint)) -> uint
```

Calculates and returns a composite score from three supplied sub-scores without modifying any contract state. Input values are clamped to the valid 0–100 range before calculation. Useful for previewing how a proposed audit or TVL change would affect the composite.

| Parameter | Type | Description |
|---|---|---|
| `a-score` | `uint` | Hypothetical audit sub-score |
| `t-score` | `uint` | Hypothetical TVL sub-score |
| `e-score` | `uint` | Hypothetical exploit-response sub-score |

---

#### `get-grade`

```
(get-grade (composite uint)) -> (string-ascii 1)
```

Converts a composite score to a letter grade string. Returns `"A"`, `"B"`, `"C"`, `"D"`, or `"F"`.

---

#### `get-evaluation-summary`

```
(get-evaluation-summary (operator principal)) -> (response {...} uint)
```

Returns a comprehensive summary tuple containing the operator's `name`, `active` status, `composite-score`, `grade`, all three sub-scores, `total-audits`, `total-exploits`, `open-exploits`, `current-tvl`, `peak-tvl`, and `last-updated` block height. Fails with `ERR-NOT-REGISTERED`.

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.0.0 or later
- [Node.js](https://nodejs.org/) v18 or later (for Vitest-based tests)
- Git

### Clone and Initialize

```bash
git clone https://github.com/your-org/spanproof.git
cd spanproof
clarinet check
```

`clarinet check` parses the contract and reports any syntax or type errors without deploying.

### Project Structure

```
spanproof/
├── contracts/
│   └── span-proof.clar        # Main contract
├── tests/
│   └── span-proof.test.ts     # Clarinet Vitest unit tests
├── Clarinet.toml              # Project manifest
└── settings/
    ├── Devnet.toml            # Local devnet configuration
    ├── Testnet.toml           # Testnet deployment settings
    └── Mainnet.toml           # Mainnet deployment settings
```

### Adding the Contract to an Existing Clarinet Project

If you are integrating SpanProof into an existing project, copy `span-proof.clar` into your `contracts/` directory and add the following entry to `Clarinet.toml`:

```toml
[contracts.span-proof]
path = "contracts/span-proof.clar"
clarity_version = 3
epoch = "3.0"
```

---

## Running Tests

Clarinet ships with a Vitest-based testing framework. From the project root:

```bash
# Run all tests once
clarinet test

# Run tests in watch mode
clarinet test --watch

# Run a specific test file
clarinet test tests/span-proof.test.ts
```

To open the Clarinet console for manual interaction:

```bash
clarinet console
```

Example console session:

```
>> (contract-call? .span-proof register-operator 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM "Wormhole")
(ok true)
>> (contract-call? .span-proof get-evaluation-summary 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)
(ok {name: "Wormhole", active: true, composite-score: u0, grade: "F", ...})
```

---

## Deployment

### Devnet (Local)

Start a local Stacks devnet node managed by Clarinet:

```bash
clarinet devnet start
```

Clarinet automatically deploys all contracts listed in `Clarinet.toml` to the devnet. The deploying address is defined in `settings/Devnet.toml` under the `[accounts.deployer]` section and becomes the `CONTRACT-OWNER`.

### Testnet

1. Fund a Stacks testnet address using the [Stacks testnet faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).
2. Add your deployer mnemonic to `settings/Testnet.toml` or export it as an environment variable per the Clarinet documentation.
3. Deploy:

```bash
clarinet deployments apply --devnet   # preview the plan first
clarinet deployments apply --testnet
```

Clarinet will generate a deployment plan at `deployments/default.testnet-plan.yaml` that lists every transaction to be broadcast. Review it before applying.

### Mainnet

1. Ensure your deployer wallet holds sufficient STX to cover the contract deployment fee.
2. Generate and review the mainnet deployment plan:

```bash
clarinet deployments generate --mainnet
```

3. Inspect `deployments/default.mainnet-plan.yaml` and confirm all contract names, addresses, and fee values are correct.
4. Apply the deployment:

```bash
clarinet deployments apply --mainnet
```

The terminal will display the transaction ID once the deployment is broadcast. Monitor confirmation status at [explorer.hiro.so](https://explorer.hiro.so).

### Post-Deployment Setup

After the contract is confirmed on-chain, the deployer address (contract owner) should complete the following steps:

1. **Add at least one reviewer** so that bridge operator data can be submitted without requiring every action to come from the owner key:

```bash
# Using the Stacks CLI or any compatible wallet interface
stx call span-proof add-reviewer <REVIEWER_ADDRESS> --fee 1000
```

2. **Register initial operators** either via the owner key or a newly added reviewer.

3. **Submit baseline TVL** for each operator using `update-tvl`.

4. **Submit any historical audits** using `submit-audit` to seed the scoring model with existing track record data before the contract is used by downstream integrators.

---

## License

MIT