# ISLX Executable Intent Specification Runtime

`policies/islx/packages/` contains GuardeFi's integration of the zero-dependency ISLX
ESM packages (`core`, `kernel`, `lens`, `codegen-evm`, `prover-smt`, `forge`, `absorb`).
The runtime subset is based on commit `fd3693a9618883b54e66379a3b6b13b7aa6b543d`.
Those upstream runtime files are byte-identical in package `@ship-gate/islx` version 2.1.0.
`runtime.json` records the reference tarball SHA-256. GuardeFi retains local changes in
`absorb/index.mjs`, `core/isl-bridge.mjs`, `codegen-evm/upgrade-guard.mjs`,
and `prover-smt/{index,smtlib,solvers}.mjs`.

GuardeFi invokes ISLX through `assurance/islx.js` to compile two-plane `.islx`
specifications, enforce explicit structural hazard decisions, run Challenger
mutation/boundary fuzz verification, prove unbounded obligations via independent
Z3 + cvc5 SMT-LIB 2.6 quorum, emit ERC-7201 namespaced Solidity `^0.8.24`
storage layouts, and gate protocol upgrades (`SHIP`, `REVIEW`, `NO_SHIP`).

## Existing GuardeFi MIT vendoring notice

Copyright (c) 2026 ISL & GuardeFi Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
