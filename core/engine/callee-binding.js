// Discharge the `callbacks` assumption from chain state at one pinned block:
// every contract the reviewed code can CALL is pinned to concrete code that
// can never call anything back.
//
//   1. The proxy's storage is read at the pinned block for every constant slot
//      either implementation loads.
//   2. Both implementations are re-analyzed with that pre-state (refining
//      across sequential calls once earlier targets are proven silent on chain).
//      Every reachable CALL must target a constant address on every path: a
//      literal, or a pinned slot value read before the path could have changed it.
//   3. The code at every target, at the same block, must be silent: no code at
//      all, or code whose complete reachability shows no CALL, CALLCODE,
//      DELEGATECALL, CREATE, CREATE2 or SELFDESTRUCT. Silent code cannot run
//      foreign code, so nothing can re-enter the reviewed contract, and it
//      cannot replace itself. An EIP-7702 delegation is never silent.
//
// The claim covers calls executed against the pinned state: a later change
// to a pinned slot (an initializer run, an admin setter) can point a call
// elsewhere. It relies on the `hashing` assumption that mapping writes never
// alias a constant slot, and on deployment evidence that the proxy runs the
// reviewed code. Nothing here can by itself produce a release verdict.
const { createHash } = require('node:crypto');
const { rpcReader, blockRef, hex, quantity } = require('../rpc');
const { resolveBytecode } = require('./bytecode');
const { analyze, quietLibraryIndices } = require('./provenance');

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const MAX_SLOTS = 512;
const MAX_CALLEES = 64;
const FOREIGN = ['CALL', 'CALLCODE', 'DELEGATECALL', 'CREATE', 'CREATE2', 'SELFDESTRUCT'];
const word = (n) => '0x' + n.toString(16).padStart(64, '0');
const address = (n) => '0x' + BigInt(n).toString(16).padStart(40, '0');

/**
 * `target`: { rpcUrl, chainId, block, proxy } (the deployment target).
 * Returns { status: 'supported' | 'unresolved', basis, evidence }.
 */
async function bindCallees(target, { dir, artifact, baseArtifact, init = '', read: injected } = {}) {
  const evidence = {};
  const open = (basis) => ({ status: 'unresolved', basis, evidence });
  const decimal = (v) => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? String(v) : v);
  const chainId = decimal(target?.chainId);
  const block = decimal(target?.block);
  if (typeof chainId !== 'string' || !/^[1-9][0-9]*$/.test(chainId)) return open('An exact chain ID is required.');
  if (typeof block !== 'string' || !/^(0|[1-9][0-9]*)$/.test(block)) return open('A pinned block number (decimal string) is required.');
  if (!ADDRESS.test(target?.proxy || '')) return open('The proxy address is required.');
  if (String(init || '').replace(/^0x/, '')) return open('Initializer calldata changes storage before any modeled call; pinned slot values would not hold.');

  const execution = resolveBytecode(dir, [baseArtifact, artifact]);
  if (execution.errors.length || execution.implementations.some((unit) => !unit)) return open(`Runtime code is unresolved: ${execution.errors.join(' ')}`);
  const libraries = execution.libraries.map((unit) => analyze(unit.runtime.hex, unit.runtime.links, { features: true }));
  const quietLibraries = quietLibraryIndices(libraries);
  const used = [...new Set(execution.graphs.flatMap((graph) => [...graph]))];
  if (used.some((index) => !quietLibraries.has(index))) return open('A linked library can invoke foreign code; its call targets are not pinned.');

  const runtimes = execution.implementations.map((unit) => unit.runtime);
  const pass = (storage, silentCallees = null) => runtimes.map(({ hex: code, links }) =>
    analyze(code, links, { features: true, quietLibraries, storage, silentCallees }));
  const loads = [...new Set(pass(new Map()).flatMap((unit) => unit.constLoads))];
  if (loads.length > MAX_SLOTS) return open(`The implementations load ${loads.length} constant slots; at most ${MAX_SLOTS} are read.`);

  const read = injected || rpcReader(target.rpcUrl);
  if (quantity(await read('eth_chainId')).toString() !== chainId) return open('RPC chain differs from the expected chain ID.');
  const anchor = blockRef(await read('eth_getBlockByNumber', [hex(BigInt(block)), false]), BigInt(block));
  const at = { blockHash: anchor.hash, requireCanonical: true };
  Object.assign(evidence, { chainId, block, blockHash: anchor.hash, proxy: target.proxy.toLowerCase() });

  const storage = new Map();
  for (const slot of loads) storage.set(BigInt('0x' + slot), BigInt(await read('eth_getStorageAt', [target.proxy, word(BigInt('0x' + slot)), at])));
  evidence.slots = Object.fromEntries([...storage].map(([slot, value]) => [word(slot), word(value)]));

  const inspected = new Map(); // hex target -> callee entry
  const silentSet = new Set(); // BigInt addresses already proven silent at this block
  let units = pass(storage, null);
  for (let round = 0; round < MAX_CALLEES; round++) {
    const knownTargets = [...new Set(units.flatMap((unit) => unit.callTargets.flatMap((site) => site.targets || [])))].sort();
    const unseen = knownTargets.filter((callee) => !inspected.has(callee));
    if (inspected.size + unseen.length > MAX_CALLEES) {
      return open(`The implementations reach more than ${MAX_CALLEES} distinct callees.`);
    }
    let grew = false;
    for (const callee of unseen) {
      const addr = address(BigInt('0x' + callee));
      const code = String(await read('eth_getCode', [addr, at])).toLowerCase().replace(/^0x/, '');
      const entry = { address: addr, codeSha256: createHash('sha256').update(Buffer.from(code, 'hex')).digest('hex') };
      if (!code) {
        entry.silent = 'no code';
        silentSet.add(BigInt('0x' + callee));
        grew = true;
      } else if (code.startsWith('ef0100')) {
        entry.problem = 'an EIP-7702 delegation';
      } else {
        const unit = analyze(code, [], { features: true });
        const foreign = unit.features.filter((op) => FOREIGN.includes(op));
        if (!unit.complete) entry.problem = `incomplete reachability (${unit.reason})`;
        else if (foreign.length) entry.problem = `reachable ${foreign.join(', ')}`;
        else {
          entry.silent = 'no reachable foreign invocation';
          silentSet.add(BigInt('0x' + callee));
          grew = true;
        }
      }
      inspected.set(callee, entry);
    }
    const loudNow = [...inspected.values()].filter((entry) => entry.problem);
    if (loudNow.length || !grew) break;
    if (!units.some((unit) => unit.callTargets.some((site) => !site.targets))) break;
    units = pass(storage, silentSet);
  }

  evidence.callees = [...inspected.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([, entry]) => entry);
  const problems = [];
  units.forEach((unit, side) => {
    const label = side ? 'candidate' : 'baseline';
    if (!unit.complete) problems.push(`The ${label} reachability is incomplete with pinned storage: ${unit.reason}.`);
    const other = unit.features.filter((op) => ['CALLCODE', 'CREATE', 'CREATE2', 'SELFDESTRUCT'].includes(op));
    if (other.length) problems.push(`The ${label} can reach ${other.join(', ')}.`);
    if (unit.delegatecalls.some((site) => !site.library)) problems.push(`The ${label} can DELEGATECALL code other than a linked library.`);
  });
  if (problems.length) return open(problems.join(' '));

  const loud = evidence.callees.filter((entry) => entry.problem);
  if (loud.length) return open(`Callee code can invoke foreign code: ${loud.map((entry) => `${entry.address} (${entry.problem})`).join('; ')}.`);

  const unpinnedProblems = [];
  units.forEach((unit, side) => {
    const label = side ? 'candidate' : 'baseline';
    const unpinned = unit.callTargets.filter((site) => !site.targets).map((site) => site.pc);
    if (unpinned.length) unpinnedProblems.push(`The ${label} CALL target at ${unpinned.join(', ')} is not a pinned constant on every path.`);
  });
  if (unpinnedProblems.length) return open(unpinnedProblems.join(' '));
  const targets = evidence.callees.map((entry) => entry.address);
  return {
    status: 'supported',
    basis: `Pinned block ${block} (${anchor.hash}) on chain ${chainId}: every reachable CALL in both implementations targets ${targets.length ? targets.join(', ') : 'no address'}, read from constant slots of proxy ${evidence.proxy} before any write that could change them, and that code cannot invoke foreign code. Holds while those slots keep their pinned values; mapping writes are assumed never to alias a constant slot.`,
    evidence,
  };
}

module.exports = { bindCallees };
