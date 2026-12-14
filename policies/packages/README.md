# Local ISL security packages

The catalog contains three data-only templates pinned by name, exact version
and SHA-256 of the package file. Its JSON descriptors hold metadata, parameter
constraints and ISL source lines. Installation expands validated parameters
offline and writes a new source file for review. Package availability does not
establish approval by an auditor, execution against a deployment or active
enforcement.

| Package version | Predicate | Required parameters |
| --- | --- | --- |
| `@isl/erc20-decimals@1.0.0` | `decimals() == expectedDecimals` | Expected integer from 0 through 255 |
| `@isl/erc20-supply-ceiling@1.0.0` | `totalSupply() <= maximumSupply` | Supply ceiling in the token's smallest units |
| `@isl/governance-threshold@1.0.0` | `getter() >= minimum` | Getter name without parentheses and minimum in that getter's units |

Obtain intended values from independently reviewed protocol requirements.
All parameters are explicit. The supply ceiling and governance minimum accept
integers from 0 through 9007199254740991, reflecting this ISL profile's exact
integer-literal range. Each check binds only the named getter. Authorization,
mint controls, full token accounting and execution-path enforcement need
separate evidence.

## Install, verify and compile

```sh
node core/isl/package-cli.js list
node core/isl/package-cli.js install @isl/erc20-decimals@1.0.0 token.isl expectedDecimals=6
node core/isl/package-cli.js verify token.isl
node core/isl/cli.js token.isl token-abi.json generated
```

Installation refuses to replace an existing file. The first source line carries
a reserved `// guardefi-package` comment containing the package name, version,
digest and canonical parameters. Verification reconstructs the source from
the pinned local template and compares every byte. Extra comments, changed
spacing, parameter edits and provenance changes invalidate that package claim.
For a custom policy, remove the claim, keep the edited source as a separate
revision and submit it for review.

A new template release needs a new version, data file and local digest pin.
The catalog does not fetch external packages or execute package scripts.
The [compiler guide](../../core/isl/README.md) describes the ABI binding,
generated targets and assumptions.
