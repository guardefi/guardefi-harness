# Guardefi ISL getter profile v1

This compiler maps an ISL entity's scalar invariants to read-only Solidity
checks for Foundry and Halmos. Both targets use the same typed predicates.
Compilation checks that the source and ABI agree. A verification result also
needs an explicit target, execution environment and engine run.

## Source and ABI

```isl
domain Treasury {
  version: "1.0.0"
  entity State {
    decimals: Int
    enabled: Boolean
    invariants {
      - decimals == 6
      - enabled == true
    }
  }
}
```

Every field binds to one zero-argument, single-output `view` or `pure` ABI
function with the same name. For example, `decimals` above can bind to
`decimals() returns (uint8)`. Its ISL property ID is
`Treasury.State.decimals.eq`. Source locations and list ordering do not enter
this ID. A revision changing the expected value retains the ID, so comparisons
can identify the change. Changing the domain, entity, getter name or operator
changes the ID. Compiled method names use source order, starting at 1.

| ISL field | ABI output | Operators | Literal |
| --- | --- | --- | --- |
| `Int` | Explicit `uint8` through `uint256`, widths divisible by eight | `==`, `!=`, `<`, `<=`, `>`, `>=` | Unsigned decimal up to 9007199254740991 and within the ABI type's range |
| `Boolean` | `bool` | `==`, `!=` | `true`, `false` |

Use a single versioned domain, one entity, at most 32 fields and 64 predicates.
Give every field an invariant. Put each predicate on a separate line, preceded
by a hyphen. Each field/operator pair occurs at most once. Version has three
decimal components. Identifiers use ASCII letters, digits and underscores
and start with a letter or underscore. Line comments start with `//`.

The compiler runs WholeStack's ISL parser and checks its AST against this
bounded profile. Unsupported source fails compilation as a whole. This profile
does not lower authorization, transaction transitions, accounting over
multiple calls, signed integers, arbitrary expressions or imported packages.
Integer literals stay within the upstream parser's exact JavaScript integer
range. A `uint256` getter's observed value can still use its full ABI width.

## Compile for CI

```sh
node core/isl/cli.js treasury.isl out/Treasury.sol/Treasury.json generated
```

The third argument must name a new directory under an existing parent. The
second can be a raw JSON ABI array or a Foundry artifact containing `abi`.
The CLI writes `GuardefiFoundry.sol` and `GuardefiHalmos.sol` and prints a JSON
manifest with compiler version, exact source SHA-256, typed predicates and
both output hashes. Source whitespace and comments affect the source digest.
The output digest identifies exact UTF-8 Solidity bytes.

Both generated contracts are abstract. Add a project-owned adapter for each
engine inside an isolated test project. The following example assumes the
generated files live beside the adapter and the fixture implements both getters.

```solidity
pragma solidity ^0.8.20;
import "./GuardefiFoundry.sol";
import "./GuardefiHalmos.sol";

contract ReadFixture {
    function decimals() external pure returns (uint8) { return 6; }
    function enabled() external pure returns (bool) { return true; }
}

contract TreasuryUnitChecks is GuardefiFoundry {
    ReadFixture private fixture;
    function setUp() public { fixture = new ReadFixture(); }
    function _guardefiTarget() internal view override returns (address) {
        return address(fixture);
    }
}

contract TreasurySymbolicChecks is GuardefiHalmos {
    ReadFixture private fixture;
    function setUp() public { fixture = new ReadFixture(); }
    function _guardefiTarget() internal view override returns (address) {
        return address(fixture);
    }
}
```

From that isolated project, run:

```sh
forge test --match-contract '^TreasuryUnitChecks$'
halmos --contract TreasurySymbolicChecks
```

For each predicate the harness calls the exact getter selector using
`STATICCALL`, requires a successful response of exactly 32 bytes, verifies
the ABI word range, then checks the approved comparison. The supplied fixture
and engine configuration determine the state covered. A concrete fixture
checks one deployment state. Carry the adapter, target source or bytecode,
compiler versions and engine settings alongside any verification result.
Getters whose values depend on caller, time, chain configuration or other
contracts need that context recorded alongside the result.

## Acceptance

`node --test test/isl-compiler.test.js` builds fresh temporary fixtures and runs
both engines against an independent matrix. It checks all six numeric
comparison operators, both Boolean operators, a changed getter pair, and
malformed ABI return words. Additional tests cover unsupported syntax, range
and ABI mismatches, source and artifact integrity, and fresh-directory export.
The matrix establishes agreement on its fixtures. It does not measure
performance against alternative verification approaches.

Upstream parser provenance and the reproducible bundling command are in
[the parser notice](vendor/NOTICE.md).

## TypeScript getter-response target

`compileTypescript(compileISL(source, abi))` emits an additional standalone
ES module, `GuardefiGetters.ts`. It exports typed getter signatures,
`sourceSha256`, and `verifyGetterResponses(words)`. Provide the raw ABI return
word from each call under its full getter signature. For example:

```ts
import { verifyGetterResponses } from './GuardefiGetters';
const results = verifyGetterResponses({
  'decimals()': '0x' + '6'.padStart(64, '0'),
  'enabled()': '0x' + '1'.padStart(64, '0'),
});
```

Each result carries its property ID, getter signature, status, normalized value
and reason. A valid observation is `satisfied` or `violated`. Absent responses,
malformed words and noncanonical Boolean or integer encodings are
`inconclusive` with a specific reason and a null value. Integer decoding uses
BigInt and preserves all 256 bits, including values beyond JavaScript's exact
number range.

The caller supplies transport and records chain, address, caller and block
provenance. This target verifies decoded getter observations. Transaction
construction, authorization and signing require different inputs and rules.

## Runtime assertion library

Use `--runtime-assertions` to also export `GuardefiRuntimeAssertions.sol`.
This opt-in library applies the ABI-bound scalar predicates at a decision point
chosen by the consuming contract. The default Foundry and Halmos artifacts
continue to describe verification jobs. The library source embeds the SHA-256
of the supplied ISL. Review the generated code and its binding before use.

```sh
node core/isl/cli.js config.isl Config.abi.json ./generated-runtime --runtime-assertions
```

A consumer can bind the reviewed getter target when it is constructed:

```solidity
pragma solidity ^0.8.20;
import {GuardefiRuntimeAssertions} from "./GuardefiRuntimeAssertions.sol";

contract DisplayConsumer {
    address internal immutable config;
    uint256 public publications;

    constructor(address reviewedConfig) { config = reviewedConfig; }

    function publish() external {
        GuardefiRuntimeAssertions.check(config);
        publications++;
    }
}
```

Each distinct getter is read once with STATICCALL from the consumer, with at
most one million gas and a single 32-byte ABI word copied back. The library
reverts on an absent target, failed call, wrong return length, noncanonical
encoding or false property. Property violations identify the target, selector
and Keccak-256 hash of the property ID. Other errors distinguish missing or
malformed readings.

The consuming operation is constrained only when it executes this call and
propagates the revert. Coverage depends on the consumer's call sites and the
bound target's behavior for that caller and block. Deployment, upgrades,
other entry points and monitoring require their own configuration and evidence.

`node --test test/isl-runtime.test.js` runs a local consumer fixture covering
successful publication, false predicates, missing code, failed reads, short
responses and invalid scalar words.

## Transaction behavior verification

The behavior profile checks one zero-value transaction against an ISL policy
and a locally built Solidity contract. Use the
[restricted transfer policy](../../policies/restricted-transfer.isl) for an
owner-authorized treasury or the [ERC-20 transfer policy](../../policies/erc20-transfer.isl)
for standard transfers, including self-transfers.

A behavior names one non-overloaded, nonpayable ABI function that returns
nothing or one Boolean. Declare up to four inputs in ABI order. `Address`
maps to `address`, `Boolean` to `bool`, and `Int` to `uint8` through `uint256`.
Use `input {}` for zero arguments. The profile supports up to eight behaviors
per domain and one to eight predicates per `pre` or `post success` block.

Predicates compare `caller` (the transaction sender), inputs, literals, and
single-word `view` or `pure` getters. Getter arguments use caller or inputs
with matching ABI types. Addresses and Booleans support equality and
inequality. The address zero is written as `0`. Unsigned integers support
all six comparisons and literals up to `9007199254740991`. Start each
predicate with an input or getter to avoid ambiguity between an initial
numeric literal and the list marker.

In `post success`, `old(getter(...))` reads the pre-call value. An operand can
include one unsigned addition or subtraction, and an out-of-range result
fails the check. An equality grants a storage change when its left side is a
live getter and its right side uses only literals, inputs, or snapshots.
Halmos must prove that the getter reads a single declared field. A
`condition implies predicate` guard compares inputs, caller or literals and
limits both the assertion and its grant. A behavior can also declare up to
eight `invariants` after `post success`. These are assumptions about the
starting state. They can use implication and arithmetic, with overflow or
underflow making the assumption false. Each assumption appears in the report.

### Run the verifier

Use Node.js 22.12 or later, Forge, Halmos, and a trusted Foundry project. The
runner rebuilds a temporary copy to get fresh ABI, runtime bytecode, storage
layout and source ASTs. The project's top-level `lib` and `node_modules`
are linked into the copy. Keep remappings and other project paths resolvable
there.

Provide one abstract `GuardefiAdapter` that extends the generated base.
The verifier copies it to `test/guardefi/GuardefiAdapter.sol` in the
temporary project. Use relative imports from that location. The adapter
deploys the target in `setUp()`, returns it through `_guardefiTarget()`,
and gives a successful concrete example per behavior in policy order.

```solidity
pragma solidity ^0.8.20;
import {Treasury} from "../../src/Treasury.sol";
import {GuardefiBehaviorBase} from "./GuardefiBehaviorBase.sol";

abstract contract GuardefiAdapter is GuardefiBehaviorBase {
    Treasury private treasury;

    function setUp() public { treasury = new Treasury(true); }
    function _guardefiTarget() internal view override returns (address) {
        return address(treasury);
    }
    function _guardefiExample1() internal view override returns (Behavior1Input memory) {
        return Behavior1Input(treasury.owner(), address(0xb0b), 1);
    }
}
```

```sh
node core/isl/cli.js policies/restricted-transfer.isl "$PROJECT" \
  --verify Treasury --adapter "$ADAPTER" > behavior-verification.json
```

Halmos first compares the target runtime with the compiled artifact and
proves the backing storage fields for grants. From arbitrary modeled storage,
it checks that a successful call satisfies preconditions, return semantics
and postconditions, and that every declared storage field outside the grants
stays unchanged. From the state deployed by the adapter, it checks that
satisfying the preconditions permits a successful call. Both Halmos and
Foundry check the concrete example, and Foundry fuzzes the deployed state.

| Status | Meaning | Exit |
| --- | --- | --- |
| `PROVEN` | Every expected check passed within the model. | 0 |
| `PROVEN_UNDER_ASSUMPTIONS` | Every expected check passed with the listed assumptions, including any immutable values fixed by the adapter. | 0 |
| `VIOLATED` | A checker found a valid counterexample. `startState` is `deployed` or `any`. An `any` state may be unreachable. | 1 |
| `INCONCLUSIVE` | A build or checker failed, timed out, missed an expected result, hit a loop bound, or returned an invalid model. | 1 |
| `UNSUPPORTED` | The verifier found a construct outside its model. See the reported reasons. | 1 |

Configurations and malformed CLI arguments can produce a usage error with
exit 2. With multiple behaviors, status precedence is `UNSUPPORTED`,
`VIOLATED`, `INCONCLUSIVE`, `PROVEN_UNDER_ASSUMPTIONS`, then `PROVEN`. The
JSON report includes checks, getter maps, assumptions, scope limits, tool
versions, and SHA-256 digests for the inputs and generated harness when
available. Results grant no signing or release authority.

Contracts are unsupported when the runtime analysis is incomplete or finds
external calls, contract creation, transient storage, self-destruct, reads of
block or transaction-origin data, self-address, gas, balances, or external
code. Linked libraries, inline assembly that writes storage or reassigns a
storage reference's `.slot`, missing compilation evidence, and unsupported
storage shapes also fall outside the model. The limit is 64 watched storage
words, with support for packed fields, supported mapping keys, fixed arrays
of scalar elements, and top-level strings, bytes, and dynamic arrays of
scalar elements. A grant needs a unique proven getter mapping. A different
target runtime is unsupported. Immutable bytes are masked for matching and
the report states that the adapter fixes their values.

The proof covers a single canonical ABI call sending zero ETH to the chosen
entry point. It assumes collision-free hashes and dynamic storage that
cannot wrap, and checks indexed data words below `2 ** 64`. It places no
guarantees on logs, gas, other contracts, or sequences of transactions.

### Validation on OpenZeppelin ERC-20

Local runs used Node.js 22.23.5, Foundry 1.7.1, Halmos 0.3.3, Solidity
0.8.28, and OpenZeppelin Contracts 5.1.0.

| Fixture transaction | Result |
| --- | --- |
| Standard `transfer` | `PROVEN_UNDER_ASSUMPTIONS`. The policy bounds the sum of the sender and recipient balances by total supply for distinct addresses. |
| `transfer` with an extra mint | `VIOLATED` from an arbitrary state. The checks detected unexpected balance and supply changes. |
| Standard `approve` | `PROVEN`. The policy grants a change to the caller-spender allowance. |
| `approve` with an unrelated balance change | `VIOLATED` from an arbitrary state. The allowance check passed and the balance preservation check failed. |

Three changes to a scratch copy showed the regression tests can detect a
weakened harness:

| Change to verifier | Fixture that failed |
| --- | --- |
| Use the deployed address for arbitrary-storage checks | Treasury defect triggered by a higher starting supply. |
| Omit storage preservation checks | Packed fee update that also changes the adjacent pause flag. |
| Allow inline assembly storage writes | Both treasury fixtures with raw storage writes. |
