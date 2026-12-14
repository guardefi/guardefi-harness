# Independent upgrade benchmark commission

**Author packet**

Build a new corpus of upgradeable-contract pairs from public EVM, Solidity and proxy standards. Include safe changes and changes that violate a clearly stated requirement. Cover authorization, asset and inventory accounting, storage compatibility, upgrade and initializer behavior, external interactions, environmental inputs, and transactional behavior. Define each expected outcome before the corpus is used for verification.

For each pair, deliver source, reproducible compiler settings, dependencies, the proxy and initial-state conditions, a clear safety claim, and an independently reviewed oracle. Document the scope and uncertainty of each label. Use only synthetic contracts and local fixtures. Deliver a hashed manifest and artifact inventory. Keep the corpus and labels private until handoff.

**Commissioning and handoff**

- Commission authors after freezing verifier source, tool identities, engine configuration and run protocol.
- Give authors only the author packet and public standards. Authors must have had no access to the engine, previous cases, results, findings or implementation details. Record author and reviewer independence.
- Freeze the oracle and artifacts before giving the runner access. Record bytecode and scope hashes and retain the first run even if it uncovers a problem.
- Run on a dedicated Linux machine with an assigned CPU set, a delegated cgroup v2 subtree with CPU and memory accounting, pinned runtime and tool binaries, one benchmark worker, one Halmos process, and controlled solver threading and host load. Record the platform, CPU, memory, environment and run configuration.
- Report agreement over all cases, agreement for decided cases, coverage, false approvals, false refusals, unverified obligations and bounds, and per-case CPU, elapsed time and peak cgroup memory. Keep the operational denial rate for expected safe upgrades visible alongside false refusals.
