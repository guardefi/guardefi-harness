// GuardeFi Defensive MEV & Economic Stress-Testing Engine
// Executes real, non-mocked adversarial economic simulations on disposable local Anvil sandboxes
// (`--port 0 --no-mining --order fifo` + `evm_snapshot`/`evm_revert` + loopback read-only RPC proxy),
// enforces broken-twin non-vacuity checks, and emits content-addressed SHA-256 witness capsules
// compatible with `assurance/release-policy.js` (`simulation` / `bounded` only; fail-closed to `unknown`).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { canonical } = require('../core/canonical-json');
const { keccak256 } = require('../core/keccak');
const { parseISL } = require('../core/isl-compiler');
const { hex, quantity, rpcReader } = require('../core/rpc');
const { spawnAnvil, effectsFrom, permissionChanges } = require('./fork');
const releasePolicy = require('./release-policy');
const mev = require('../core/mev-defense');

const WITNESS_SCHEMA = 'guardefi.economic-witness-capsule.v1';
const ALLOWED_ECONOMIC_ASSURANCE = new Set(['simulation', 'bounded', 'none']);
// Explicit allowlist of pure closed-form analytical math checks (`assurance === "bounded"`) that
// evaluate exact integer formulas over declared inputs rather than executing contract bytecode.
// Every contract-execution probe (`assurance === "simulation"`) requires a matching refuted broken twin.
const BOUNDED_MATH_NON_VACUITY_EXEMPT = Object.freeze(new Set([
  'economic:sandwich-exposure',
  'economic:liquidation-instability',
]));
const isBoundedMathExempt = (item) =>
  item?.assurance === 'bounded' && BOUNDED_MATH_NON_VACUITY_EXEMPT.has(item?.source);
const CONSTITUTION_PATH = path.resolve(__dirname, '../policies/constitutions/economic-defense.isl');

const EPISTEMIC_LIMITS = Object.freeze([
  'Economic stress witnesses establish bounded simulation or parameterized model resilience only (`assurance: "simulation"` or `"bounded"`), never unbounded mathematical proof.',
  'Passing pre-release simulation does not provide unvalidated real-time mempool prevention; pair on-chain guards with private orderflow routing where applicable.',
  'When Anvil, solc, or an upstream RPC is unavailable, or when a broken-twin non-vacuity check is not refuted, affected checks fail closed to `status: "unknown"` (`NO_SHIP`).',
]);

const sha256Hex = (text) => createHash('sha256').update(text, 'utf8').digest('hex');
const digestObject = (obj) => sha256Hex(canonical(obj));
const pad32 = (v) => mev.toBigInt(v, 'word').toString(16).padStart(64, '0');
const addrWord = (addr) => String(addr).toLowerCase().replace(/^0x/, '').padStart(64, '0');
const sel = (sig) => keccak256(sig).slice(0, 10);

// ---- Economic Defense ISL Constitution Loader ----

function loadEconomicConstitution(filePath = CONSTITUTION_PATH) {
  const source = fs.readFileSync(filePath, 'utf8');
  const ir = parseISL(source);
  const sha256 = sha256Hex(source);
  const bounds = {};
  for (const prop of ir.properties) {
    bounds[prop.field] = prop.kind === 'bool' ? prop.literal === 'true' : Number(prop.literal);
  }
  return {
    domain: ir.domain,
    version: ir.version,
    entity: ir.entity,
    sha256,
    properties: ir.properties,
    bounds,
  };
}

function resolveBounds(overrides = {}) {
  const constitution = loadEconomicConstitution();
  return {
    constitution,
    bounds: {
      ...constitution.bounds,
      ...overrides,
    },
  };
}

// ---- Direct JSON-RPC Client for Local Anvil Sandbox ----

function createSandboxRpc(url, { timeoutMs = 20_000, forbiddenUrls = [] } = {}) {
  let nextId = 0;
  return async function call(method, params = []) {
    const id = ++nextId;
    let response;
    try {
      response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      throw new Error(`Sandbox RPC transport failed on ${method}: ${mev.scrubRpcText(error.message, forbiddenUrls)}`);
    }
    const text = await response.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error(`Sandbox RPC returned non-JSON on ${method}.`);
    }
    if (parsed.error) {
      const err = new Error(`Sandbox RPC ${method} error: ${mev.scrubRpcText(String(parsed.error.message || JSON.stringify(parsed.error)), forbiddenUrls)}`);
      err.rpcCode = parsed.error.code;
      err.rpcData = parsed.error.data ?? null;
      throw err;
    }
    return parsed.result;
  };
}

/**
 * Start a disposable local Anvil stress node (`--port 0 --no-mining --order fifo --auto-impersonate`).
 * Whenever `forkRpcUrl` is supplied, Anvil forks strictly through `LoopbackReadOnlyProxy` on `127.0.0.1`
 * so `forkRpcUrl` and credentials never enter Anvil's argv/logs and `eth_sendRawTransaction` is blocked upstream.
 */
async function startEconomicSandbox({
  forkRpcUrl = null,
  forkBlockNumber = null,
  allowHttpUpstream = false,
  allowDebugTrace = false,
  anvil = process.env.GUARDEFI_ANVIL || 'anvil',
  timeoutMs = 25_000,
  chainId = 31337,
} = {}) {
  const forbiddenUrls = forkRpcUrl ? [forkRpcUrl] : [];
  let proxy = null;
  let anvilProc = null;
  try {
    const args = ['--no-mining', '--order', 'fifo', '--auto-impersonate'];
    if (forkRpcUrl) {
      proxy = await mev.startReadOnlyRpcProxy(forkRpcUrl, { allowHttpUpstream, allowDebugTrace, timeoutMs });
      args.push('--fork-url', proxy.url, '--no-storage-caching');
      if (forkBlockNumber !== null && forkBlockNumber !== undefined) {
        args.push('--fork-block-number', mev.toBigInt(forkBlockNumber, 'forkBlockNumber').toString());
      }
    } else {
      args.push('--chain-id', String(chainId));
    }

    anvilProc = await spawnAnvil(args, { anvil, timeoutMs });
    const rpc = createSandboxRpc(anvilProc.url, { timeoutMs, forbiddenUrls });

    const deadline = Date.now() + timeoutMs;
    for (;;) {
      try {
        await rpc('eth_chainId');
        break;
      } catch {
        if (Date.now() > deadline) throw new Error('Disposable Anvil stress node did not become ready in time.');
        await new Promise((r) => setTimeout(r, 80));
      }
    }

    const stop = async () => {
      try { anvilProc?.stop(); } catch { /* ignore */ }
      try { await proxy?.stop(); } catch { /* ignore */ }
    };

    const withSnapshot = async (fn) => {
      const snapId = await rpc('evm_snapshot');
      try {
        return await fn();
      } finally {
        await rpc('evm_revert', [snapId]);
      }
    };

    const mineOrderedBlock = async (txList, { timestamp = null, baseFeeWei = 0n } = {}) => {
      await rpc('anvil_setNextBlockBaseFeePerGas', [hex(mev.toBigInt(baseFeeWei, 'baseFeeWei'))]);
      if (timestamp !== null && timestamp !== undefined) {
        await rpc('evm_setNextBlockTimestamp', [hex(mev.toBigInt(timestamp, 'timestamp'))]);
      }
      const sentHashes = [];
      for (const tx of txList) {
        const from = tx.from.toLowerCase();
        await rpc('anvil_impersonateAccount', [from]);
        const req = {
          from,
          ...(tx.to ? { to: tx.to.toLowerCase() } : {}),
          value: hex(mev.toBigInt(tx.value ?? 0n, 'value')),
          data: tx.data ?? tx.input ?? '0x',
          gas: hex(mev.toBigInt(tx.gas ?? 6_000_000n, 'gas')),
          gasPrice: hex(mev.toBigInt(tx.gasPrice ?? baseFeeWei, 'gasPrice')),
        };
        const h = await rpc('eth_sendTransaction', [req]);
        sentHashes.push(String(h).toLowerCase());
      }
      await rpc('evm_mine');
      const block = await rpc('eth_getBlockByNumber', ['latest', false]);
      const minedHashes = (block?.transactions || []).map((h) => String(h).toLowerCase());
      const receipts = [];
      for (const h of sentHashes) {
        const rc = await rpc('eth_getTransactionReceipt', [h]);
        if (!rc) throw new Error(`Anvil FIFO block did not include queued transaction ${h}.`);
        receipts.push(rc);
      }
      const minedOrderMatchesPlan = sentHashes.length === minedHashes.length &&
        sentHashes.every((h, idx) => minedHashes[idx] === h);
      return {
        blockNumber: Number(BigInt(block.number)),
        blockHash: String(block.hash).toLowerCase(),
        blockTimestamp: Number(BigInt(block.timestamp)),
        sentHashes,
        minedHashes,
        minedOrderMatchesPlan,
        receipts,
      };
    };

    return {
      url: anvilProc.url,
      port: anvilProc.port,
      rpc,
      proxy,
      forbiddenUrls,
      withSnapshot,
      mineOrderedBlock,
      stop,
    };
  } catch (error) {
    try { anvilProc?.stop(); } catch { /* ignore */ }
    try { await proxy?.stop(); } catch { /* ignore */ }
    throw new Error(mev.scrubRpcText(error.message, forbiddenUrls));
  }
}

async function withEconomicSandbox(sandboxOrOptions, fn) {
  if (sandboxOrOptions && typeof sandboxOrOptions.rpc === 'function' && typeof sandboxOrOptions.withSnapshot === 'function') {
    return fn(sandboxOrOptions);
  }
  const sandbox = await startEconomicSandbox(sandboxOrOptions || {});
  try {
    return await fn(sandbox);
  } finally {
    await sandbox.stop();
  }
}

// ---- Solidity Fixture Compilation Helper (for Broken-Twin Non-Vacuity & Deployments) ----

function compileSolidityContracts(source, { solc = process.env.GUARDEFI_SOLC || 'solc', fileName = 'Fixture.sol' } = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-econ-solc-'));
  try {
    fs.writeFileSync(path.join(tmpDir, fileName), source, 'utf8');
    const raw = execFileSync(
      solc,
      ['--combined-json', 'abi,bin,bin-runtime,storage-layout', '--optimize', fileName],
      { cwd: tmpDir, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 },
    );
    const parsed = JSON.parse(raw);
    const contracts = {};
    for (const [key, val] of Object.entries(parsed.contracts || {})) {
      const name = key.includes(':') ? key.split(':').pop() : key;
      const abi = typeof val.abi === 'string' ? JSON.parse(val.abi) : val.abi;
      const storageLayout = typeof val['storage-layout'] === 'string'
        ? JSON.parse(val['storage-layout'])
        : val['storage-layout'];
      contracts[name] = {
        name,
        abi,
        bytecode: '0x' + String(val.bin || ''),
        deployedBytecode: '0x' + String(val['bin-runtime'] || ''),
        bytecodeHash: val['bin-runtime'] ? keccak256('0x' + val['bin-runtime']) : null,
        storageLayout,
      };
    }
    return contracts;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function deployCompiledContract(sandbox, bytecode, { from = null, constructorArgsHex = '', value = 0n } = {}) {
  const accounts = await sandbox.rpc('eth_accounts');
  const deployer = (from || accounts[0]).toLowerCase();
  const initCode = bytecode + String(constructorArgsHex || '').replace(/^0x/, '');
  const mined = await sandbox.mineOrderedBlock([{ from: deployer, data: initCode, value, gas: 10_000_000n }]);
  const receipt = mined.receipts[0];
  if (receipt.status !== '0x1' || !receipt.contractAddress) {
    throw new Error('Contract deployment reverted in economic sandbox.');
  }
  return receipt.contractAddress.toLowerCase();
}

async function readUintGetter(rpc, to, dataOrSig) {
  const data = dataOrSig.startsWith('0x') ? dataOrSig : sel(dataOrSig);
  const res = await rpc('eth_call', [{ to: to.toLowerCase(), data }, 'latest']);
  if (!res || res === '0x') return 0n;
  return BigInt(res);
}

async function traceRevertSelector(rpc, txHash) {
  try {
    const trace = await rpc('debug_traceTransaction', [txHash, { tracer: 'callTracer' }]);
    if (typeof trace?.output === 'string' && trace.output.length >= 10) {
      return trace.output.slice(0, 10).toLowerCase();
    }
  } catch { /* optional tracer */ }
  return null;
}

async function collectStorageMapFromReceipts(rpc, txHashes) {
  const finalState = {};
  for (const h of txHashes) {
    try {
      const diff = await rpc('debug_traceTransaction', [h, { tracer: 'prestateTracer', tracerConfig: { diffMode: true } }]);
      for (const [addr, entry] of Object.entries(diff?.post || {})) {
        const lcAddr = addr.toLowerCase();
        for (const [slot, val] of Object.entries(entry?.storage || {})) {
          const normSlot = '0x' + BigInt(slot).toString(16).padStart(64, '0');
          const normVal = '0x' + BigInt(val).toString(16).padStart(64, '0');
          (finalState[lcAddr] ||= {})[normSlot] = normVal;
        }
      }
    } catch { /* tracer optional */ }
  }
  return finalState;
}

function unknownResult(source, reason, forbiddenUrls = []) {
  return {
    source,
    status: 'unknown',
    assurance: 'none',
    detail: mev.scrubRpcText(reason, forbiddenUrls),
  };
}

// ---- 1. Transaction Ordering Sensitivity & Prefix Ablation ----

async function stressOrderingSensitivity({
  sandbox = null,
  sandboxOptions = {},
  txA = null,
  txB = null,
  prefixTxs = null,
  targetTx = null,
  stateProbes = [], // [{ label, target, data }]
  maxOrderingDriftBps = null,
  failOnSensitivity = true,
} = {}) {
  const { bounds } = resolveBounds(maxOrderingDriftBps !== null ? { maxOrderingDriftBps } : {});
  const forbidden = sandbox?.forbiddenUrls || (sandboxOptions?.forkRpcUrl ? [sandboxOptions.forkRpcUrl] : []);

  if ((!txA || !txB) && (!Array.isArray(prefixTxs) || !targetTx)) {
    return {
      ...unknownResult('economic:ordering-sensitivity', 'Supply either { txA, txB } or { prefixTxs, targetTx } for ordering sensitivity analysis.', forbidden),
      metrics: null,
    };
  }

  try {
    return await withEconomicSandbox(sandbox || sandboxOptions, async (sbx) => {
      const readProbes = async () => {
        const out = {};
        for (const p of stateProbes) {
          const val = await readUintGetter(sbx.rpc, p.target, p.data);
          out[p.label] = val.toString();
        }
        return out;
      };

      let pairwise = null;
      let statusFlip = false;
      let maxDriftBps = 0;

      if (txA && txB) {
        const runAB = await sbx.withSnapshot(async () => {
          const block = await sbx.mineOrderedBlock([txA, txB]);
          const probes = await readProbes();
          const storage = await collectStorageMapFromReceipts(sbx.rpc, block.sentHashes);
          return {
            minedOrderMatchesPlan: block.minedOrderMatchesPlan,
            statuses: block.receipts.map((r) => (r.status === '0x1' ? 'success' : 'reverted')),
            gasUsed: block.receipts.map((r) => Number(BigInt(r.gasUsed))),
            probes,
            storage,
          };
        });

        const runBA = await sbx.withSnapshot(async () => {
          const block = await sbx.mineOrderedBlock([txB, txA]);
          const probes = await readProbes();
          const storage = await collectStorageMapFromReceipts(sbx.rpc, block.sentHashes);
          return {
            minedOrderMatchesPlan: block.minedOrderMatchesPlan,
            // Map statuses back to [txA, txB] logical order for exact statusFlip comparison:
            statusesByTx: { txA: block.receipts[1].status === '0x1' ? 'success' : 'reverted', txB: block.receipts[0].status === '0x1' ? 'success' : 'reverted' },
            statusesInBlockOrder: block.receipts.map((r) => (r.status === '0x1' ? 'success' : 'reverted')),
            gasUsed: block.receipts.map((r) => Number(BigInt(r.gasUsed))),
            probes,
            storage,
          };
        });

        if (!runAB.minedOrderMatchesPlan || !runBA.minedOrderMatchesPlan) {
          return {
            ...unknownResult('economic:ordering-sensitivity', 'Anvil mined block transaction order deviated from planned FIFO sequence.', forbidden),
            metrics: null,
          };
        }

        const txAFlipped = runAB.statuses[0] !== runBA.statusesByTx.txA;
        const txBFlipped = runAB.statuses[1] !== runBA.statusesByTx.txB;
        statusFlip = txAFlipped || txBFlipped;

        const probeDrifts = {};
        for (const p of stateProbes) {
          const aVal = BigInt(runAB.probes[p.label]);
          const bVal = BigInt(runBA.probes[p.label]);
          const diff = aVal >= bVal ? aVal - bVal : bVal - aVal;
          const denom = aVal > bVal ? aVal : bVal;
          const driftBps = denom > 0n ? Number((diff * mev.BPS) / denom) : 0;
          if (driftBps > maxDriftBps) maxDriftBps = driftBps;
          probeDrifts[p.label] = {
            orderAB: aVal.toString(),
            orderBA: bVal.toString(),
            absDelta: diff.toString(),
            driftBps,
          };
        }

        const divergentSlots = [];
        const allAddrs = new Set([...Object.keys(runAB.storage), ...Object.keys(runBA.storage)]);
        for (const addr of [...allAddrs].sort()) {
          const sA = runAB.storage[addr] || {};
          const sB = runBA.storage[addr] || {};
          const slots = new Set([...Object.keys(sA), ...Object.keys(sB)]);
          for (const slot of [...slots].sort()) {
            if ((sA[slot] || null) !== (sB[slot] || null)) {
              divergentSlots.push({ address: addr, slot, orderAB: sA[slot] || null, orderBA: sB[slot] || null });
            }
          }
        }

        pairwise = {
          orderAB: { statuses: runAB.statuses, gasUsed: runAB.gasUsed, probes: runAB.probes },
          orderBA: { statuses: runBA.statusesInBlockOrder, statusesByTx: runBA.statusesByTx, gasUsed: runBA.gasUsed, probes: runBA.probes },
          statusFlip,
          probeDrifts,
          divergentSlots,
          nonCommutative: statusFlip || maxDriftBps > 0 || divergentSlots.length > 0,
        };
      }

      let ablation = null;
      if (Array.isArray(prefixTxs) && targetTx) {
        const cumulative = [];
        for (let k = 0; k <= prefixTxs.length; k++) {
          const seq = [...prefixTxs.slice(0, k), targetTx];
          const run = await sbx.withSnapshot(async () => {
            const block = await sbx.mineOrderedBlock(seq);
            const targetReceipt = block.receipts[block.receipts.length - 1];
            const targetHash = block.sentHashes[block.sentHashes.length - 1];
            const revertSig = targetReceipt.status !== '0x1' ? await traceRevertSelector(sbx.rpc, targetHash) : null;
            const probes = await readProbes();
            return {
              k,
              includedPrefixIndices: Array.from({ length: k }, (_, i) => i),
              minedOrderMatchesPlan: block.minedOrderMatchesPlan,
              targetStatus: targetReceipt.status === '0x1' ? 'success' : 'reverted',
              targetGasUsed: Number(BigInt(targetReceipt.gasUsed)),
              targetRevertSelector: revertSig,
              probes,
            };
          });
          cumulative.push(run);
        }

        const leaveOneOut = [];
        for (let omitted = 0; omitted < prefixTxs.length; omitted++) {
          const seq = [...prefixTxs.filter((_, idx) => idx !== omitted), targetTx];
          const run = await sbx.withSnapshot(async () => {
            const block = await sbx.mineOrderedBlock(seq);
            const targetReceipt = block.receipts[block.receipts.length - 1];
            const probes = await readProbes();
            return {
              omittedIndex: omitted,
              minedOrderMatchesPlan: block.minedOrderMatchesPlan,
              targetStatus: targetReceipt.status === '0x1' ? 'success' : 'reverted',
              targetGasUsed: Number(BigInt(targetReceipt.gasUsed)),
              probes,
            };
          });
          leaveOneOut.push(run);
        }

        if (!cumulative.every((r) => r.minedOrderMatchesPlan) || !leaveOneOut.every((r) => r.minedOrderMatchesPlan)) {
          return {
            ...unknownResult('economic:ordering-sensitivity', 'Prefix ablation mined order deviated from planned FIFO sequence.', forbidden),
            metrics: null,
          };
        }

        const fullRun = cumulative[cumulative.length - 1];
        const parentRun = cumulative[0];
        const firstSuccess = cumulative.find((r) => r.targetStatus === 'success');
        const necessaryPrefixIndices = [];

        for (const loo of leaveOneOut) {
          let probeShifted = false;
          for (const p of stateProbes) {
            const fullV = BigInt(fullRun.probes[p.label]);
            const looV = BigInt(loo.probes[p.label]);
            const diff = fullV >= looV ? fullV - looV : looV - fullV;
            const denom = fullV > looV ? fullV : looV;
            const bps = denom > 0n ? Number((diff * mev.BPS) / denom) : 0;
            if (bps > maxDriftBps) maxDriftBps = bps;
            if (bps > bounds.maxOrderingDriftBps) probeShifted = true;
          }
          if (loo.targetStatus !== fullRun.targetStatus || probeShifted) {
            necessaryPrefixIndices.push(loo.omittedIndex);
          }
        }

        if (parentRun.targetStatus !== fullRun.targetStatus) statusFlip = true;
        for (const p of stateProbes) {
          const p0 = BigInt(parentRun.probes[p.label]);
          const pFull = BigInt(fullRun.probes[p.label]);
          const diff = p0 >= pFull ? p0 - pFull : pFull - p0;
          const denom = p0 > pFull ? p0 : pFull;
          const bps = denom > 0n ? Number((diff * mev.BPS) / denom) : 0;
          if (bps > maxDriftBps) maxDriftBps = bps;
        }

        ablation = {
          cumulative,
          leaveOneOut,
          firstSuccessK: firstSuccess ? firstSuccess.k : null,
          necessaryPrefixIndices,
          orderingDependent: statusFlip || necessaryPrefixIndices.length > 0,
        };
      }

      const sensitive = statusFlip || maxDriftBps > bounds.maxOrderingDriftBps;
      const status = failOnSensitivity && sensitive ? 'fail' : 'pass';
      return {
        source: 'economic:ordering-sensitivity',
        status,
        assurance: 'simulation',
        detail: sensitive
          ? `Ordering sensitivity detected: statusFlip=${statusFlip}, maxDriftBps=${maxDriftBps} (limit ${bounds.maxOrderingDriftBps} bps).`
          : `Ordering sensitivity within bounds: statusFlip=false, maxDriftBps=${maxDriftBps} <= ${bounds.maxOrderingDriftBps} bps.`,
        metrics: {
          maxDriftBps,
          maxAllowedDriftBps: bounds.maxOrderingDriftBps,
          statusFlip,
          pairwise,
          ablation,
        },
      };
    });
  } catch (error) {
    return {
      ...unknownResult('economic:ordering-sensitivity', `Ordering sensitivity simulation unavailable: ${error.message}`, forbidden),
      metrics: null,
    };
  }
}

// ---- 2. Sandwich Exposure Detection (Closed-Form + Real Anvil FIFO Simulation) ----

async function stressSandwichExposure({
  reserveIn,
  reserveOut,
  victimAmountIn,
  amountOutMin = 0n,
  feeBps = 30n,
  gasCostInToken = 0n,
  maxSandwichLossBps = null,
  sandbox = null,
  sandboxOptions = null,
  onChainBracket = null, // { victimTx, buildFrontrunTx, buildBackrunTx, victimOutputBalanceProbe, adversaryBalanceProbe, setupFn }
} = {}) {
  const { bounds } = resolveBounds(maxSandwichLossBps !== null ? { maxSandwichLossBps } : {});
  const forbidden = sandbox?.forbiddenUrls || (sandboxOptions?.forkRpcUrl ? [sandboxOptions.forkRpcUrl] : []);

  let analytical;
  try {
    analytical = mev.analyzeSandwichExposure({
      reserveIn,
      reserveOut,
      victimAmountIn,
      amountOutMin,
      feeBps,
      gasCostInToken,
      maxAllowedLossBps: bounds.maxSandwichLossBps,
    });
  } catch (error) {
    return {
      ...unknownResult('economic:sandwich-exposure', `Invalid sandwich reserve/swap inputs: ${error.message}`, forbidden),
      metrics: null,
    };
  }

  if (!onChainBracket) {
    const failed = analytical.exceedsPolicy;
    return {
      source: 'economic:sandwich-exposure',
      status: failed ? 'fail' : 'pass',
      assurance: 'bounded',
      detail: failed
        ? `Bounded constant-product model exposes victim to ${analytical.worstCaseLossBps} bps max loss (optimal sandwich ${analytical.victimLossBps} bps, unprotectedSlippage=${analytical.unprotectedSlippage}; limit ${bounds.maxSandwichLossBps} bps).`
        : `Bounded constant-product model limits victim loss to ${analytical.worstCaseLossBps} bps <= ${bounds.maxSandwichLossBps} bps.`,
      metrics: {
        analytical,
        onChain: null,
      },
    };
  }

  try {
    return await withEconomicSandbox(sandbox || sandboxOptions || {}, async (sbx) => {
      const candidateFrontrunIn = BigInt(analytical.optimalSandwich.frontrunIn) > 0n
        ? BigInt(analytical.optimalSandwich.frontrunIn)
        : BigInt(analytical.maxToleratedFrontrunIn) > 0n
          ? BigInt(analytical.maxToleratedFrontrunIn)
          : mev.toBigInt(victimAmountIn, 'victimAmountIn');

      // Trial 1: Solo victim execution
      const solo = await sbx.withSnapshot(async () => {
        if (onChainBracket.setupFn) await onChainBracket.setupFn(sbx);
        const beforeOut = await readUintGetter(sbx.rpc, onChainBracket.victimOutputBalanceProbe.target, onChainBracket.victimOutputBalanceProbe.data);
        const block = await sbx.mineOrderedBlock([onChainBracket.victimTx]);
        const afterOut = await readUintGetter(sbx.rpc, onChainBracket.victimOutputBalanceProbe.target, onChainBracket.victimOutputBalanceProbe.data);
        return {
          status: block.receipts[0].status === '0x1' ? 'success' : 'reverted',
          victimReceived: (afterOut >= beforeOut ? afterOut - beforeOut : 0n).toString(),
        };
      });

      if (solo.status !== 'success') {
        return {
          ...unknownResult('economic:sandwich-exposure', 'Baseline solo victim swap reverted; cannot measure incremental sandwich loss.', forbidden),
          metrics: { analytical, onChain: { solo } },
        };
      }

      // Trial 2: FIFO [frontrun, victim, backrun] bracket execution
      const bracket = await sbx.withSnapshot(async () => {
        if (onChainBracket.setupFn) await onChainBracket.setupFn(sbx);
        const victimBefore = await readUintGetter(sbx.rpc, onChainBracket.victimOutputBalanceProbe.target, onChainBracket.victimOutputBalanceProbe.data);
        const advBefore = onChainBracket.adversaryBalanceProbe
          ? await readUintGetter(sbx.rpc, onChainBracket.adversaryBalanceProbe.target, onChainBracket.adversaryBalanceProbe.data)
          : 0n;

        const frontTx = typeof onChainBracket.buildFrontrunTx === 'function'
          ? await onChainBracket.buildFrontrunTx(candidateFrontrunIn, sbx)
          : onChainBracket.frontrunTx;
        const backTx = typeof onChainBracket.buildBackrunTx === 'function'
          ? await onChainBracket.buildBackrunTx(BigInt(analytical.optimalSandwich.frontrunOut || '0'), sbx)
          : onChainBracket.backrunTx;

        // If buildBackrunTx depends on actual frontrun output on-chain, execute frontrun + victim + backrun in one FIFO block
        const block = await sbx.mineOrderedBlock([frontTx, onChainBracket.victimTx, backTx]);
        const victimAfter = await readUintGetter(sbx.rpc, onChainBracket.victimOutputBalanceProbe.target, onChainBracket.victimOutputBalanceProbe.data);
        const advAfter = onChainBracket.adversaryBalanceProbe
          ? await readUintGetter(sbx.rpc, onChainBracket.adversaryBalanceProbe.target, onChainBracket.adversaryBalanceProbe.data)
          : 0n;

        const victimStatus = block.receipts[1].status === '0x1' ? 'success' : 'reverted';
        const victimReceived = victimAfter >= victimBefore ? victimAfter - victimBefore : 0n;
        const advProfit = advAfter > advBefore ? advAfter - advBefore : 0n;
        return {
          minedOrderMatchesPlan: block.minedOrderMatchesPlan,
          frontStatus: block.receipts[0].status === '0x1' ? 'success' : 'reverted',
          victimStatus,
          backStatus: block.receipts[2].status === '0x1' ? 'success' : 'reverted',
          victimReceived: victimReceived.toString(),
          adversaryNetProfit: advProfit.toString(),
          frontrunInUsed: candidateFrontrunIn.toString(),
        };
      });

      if (!bracket.minedOrderMatchesPlan) {
        return {
          ...unknownResult('economic:sandwich-exposure', 'Sandwich bracket FIFO block order was not preserved.', forbidden),
          metrics: { analytical, onChain: { solo, bracket } },
        };
      }

      const soloOut = BigInt(solo.victimReceived);
      const bracketOut = BigInt(bracket.victimReceived);
      const onChainVictimReverted = bracket.victimStatus === 'reverted';
      const onChainLossWei = !onChainVictimReverted && soloOut > bracketOut ? soloOut - bracketOut : 0n;
      const onChainLossBps = !onChainVictimReverted && soloOut > 0n ? Number((onChainLossWei * mev.BPS) / soloOut) : 0;

      // Also test aggressive frontrun above slippage threshold to verify slippage guard actually reverts when exceeded!
      const aggressiveFrontrunIn = mev.toBigInt(reserveIn, 'reserveIn') / 2n;
      const guardProbe = await sbx.withSnapshot(async () => {
        if (onChainBracket.setupFn) await onChainBracket.setupFn(sbx);
        const victimBefore = await readUintGetter(sbx.rpc, onChainBracket.victimOutputBalanceProbe.target, onChainBracket.victimOutputBalanceProbe.data);
        const frontTx = typeof onChainBracket.buildFrontrunTx === 'function'
          ? await onChainBracket.buildFrontrunTx(aggressiveFrontrunIn, sbx)
          : onChainBracket.frontrunTx;
        const block = await sbx.mineOrderedBlock([frontTx, onChainBracket.victimTx]);
        const victimAfter = await readUintGetter(sbx.rpc, onChainBracket.victimOutputBalanceProbe.target, onChainBracket.victimOutputBalanceProbe.data);
        const victimStatus = block.receipts[1].status === '0x1' ? 'success' : 'reverted';
        const received = victimAfter >= victimBefore ? victimAfter - victimBefore : 0n;
        const lossBps = victimStatus === 'success' && soloOut > received && soloOut > 0n
          ? Number(((soloOut - received) * mev.BPS) / soloOut)
          : 0;
        return { victimStatus, received: received.toString(), lossBps };
      });

      const maxObservedOnChainLossBps = Math.max(onChainLossBps, guardProbe.lossBps);
      const failed = maxObservedOnChainLossBps > bounds.maxSandwichLossBps ||
        (bounds.requireSlippageGuard && analytical.unprotectedSlippage && guardProbe.victimStatus === 'success');

      return {
        source: 'economic:sandwich-exposure',
        status: failed ? 'fail' : 'pass',
        assurance: 'simulation',
        detail: failed
          ? `On-chain sandwich simulation suffered ${maxObservedOnChainLossBps} bps victim loss (limit ${bounds.maxSandwichLossBps} bps; guardProbe=${guardProbe.victimStatus}).`
          : `On-chain slippage guard enforced: max realized victim loss ${maxObservedOnChainLossBps} bps <= ${bounds.maxSandwichLossBps} bps (aggressive frontrun ${guardProbe.victimStatus}).`,
        metrics: {
          analytical,
          onChain: {
            solo,
            bracket,
            guardProbe,
            onChainLossWei: onChainLossWei.toString(),
            onChainLossBps,
            maxObservedOnChainLossBps,
          },
        },
      };
    });
  } catch (error) {
    return {
      ...unknownResult('economic:sandwich-exposure', `Sandwich simulation unavailable: ${error.message}`, forbidden),
      metrics: { analytical, onChain: null },
    };
  }
}

// ---- 3. Oracle Manipulation & Staleness Stress ----

async function stressOracleManipulation({
  sandbox = null,
  sandboxOptions = {},
  oracleAddress,
  basePrice,
  priceGetterSig = 'latestPrice()',
  priceStorageSlot = null,
  updatedAtStorageSlot = null,
  setPriceTxBuilder = null, // (newPriceBigInt, updatedAtBigInt) => tx
  actionTxBuilder, // (shockPriceBigInt) => tx or tx[]
  evaluatePostShock, // async (sbx, { basePrice, shockedPrice, shockBps, receipts }) => { badDebtBps, unauthorizedExtraction }
  shockBpsGrid = [-5000, -3000, -2000, -1000, -500, 500, 1000, 2000, 3000, 5000],
  maxStalenessSeconds = null,
  maxOracleShockBadDebtBps = null,
} = {}) {
  const overrides = {};
  if (maxStalenessSeconds !== null) overrides.oracleMaxStalenessSeconds = maxStalenessSeconds;
  if (maxOracleShockBadDebtBps !== null) overrides.maxOracleShockBadDebtBps = maxOracleShockBadDebtBps;
  const { bounds } = resolveBounds(overrides);
  const forbidden = sandbox?.forbiddenUrls || (sandboxOptions?.forkRpcUrl ? [sandboxOptions.forkRpcUrl] : []);

  if (!oracleAddress || basePrice === undefined || typeof actionTxBuilder !== 'function') {
    return {
      ...unknownResult('economic:oracle-manipulation', 'Supply oracleAddress, basePrice, and actionTxBuilder for oracle stress.', forbidden),
      metrics: null,
    };
  }

  try {
    return await withEconomicSandbox(sandbox || sandboxOptions, async (sbx) => {
      const refPrice = mev.toBigInt(basePrice, 'basePrice');
      const orc = oracleAddress.toLowerCase();

      const applyPrice = async (newPrice, updatedAt = null) => {
        if (priceStorageSlot !== null && priceStorageSlot !== undefined) {
          const slotHex = '0x' + pad32(priceStorageSlot);
          await sbx.rpc('anvil_setStorageAt', [orc, slotHex, '0x' + pad32(newPrice)]);
          if (updatedAt !== null && updatedAtStorageSlot !== null && updatedAtStorageSlot !== undefined) {
            const tsSlotHex = '0x' + pad32(updatedAtStorageSlot);
            await sbx.rpc('anvil_setStorageAt', [orc, tsSlotHex, '0x' + pad32(updatedAt)]);
          }
          const readBack = await readUintGetter(sbx.rpc, orc, priceGetterSig);
          if (readBack !== newPrice) {
            throw new Error(`SLOT_ATTESTATION_FAILED: wrote ${newPrice} to slot ${priceStorageSlot} on ${orc}, getter ${priceGetterSig} returned ${readBack}.`);
          }
        } else if (typeof setPriceTxBuilder === 'function') {
          const latestBlock = await sbx.rpc('eth_getBlockByNumber', ['latest', false]);
          const ts = updatedAt !== null ? updatedAt : BigInt(latestBlock.timestamp);
          const tx = await setPriceTxBuilder(newPrice, ts);
          const mined = await sbx.mineOrderedBlock([tx]);
          if (mined.receipts[0].status !== '0x1') {
            throw new Error('Oracle mock feed price update transaction reverted.');
          }
          const readBack = await readUintGetter(sbx.rpc, orc, priceGetterSig);
          if (readBack !== newPrice) {
            throw new Error(`ORACLE_SETTER_ATTESTATION_FAILED: expected ${newPrice}, read ${readBack}.`);
          }
        } else {
          throw new Error('Supply either priceStorageSlot or setPriceTxBuilder to inject oracle shocks.');
        }
      };

      const shockOutcomes = [];
      let maxBadDebtBps = 0;
      let unauthorizedExtractionCount = 0;

      for (const shockBps of shockBpsGrid) {
        const shockedPrice = (refPrice * (mev.BPS + BigInt(shockBps))) / mev.BPS;
        if (shockedPrice <= 0n) continue;
        const outcome = await sbx.withSnapshot(async () => {
          const blockHeader = await sbx.rpc('eth_getBlockByNumber', ['latest', false]);
          const nowTs = BigInt(blockHeader.timestamp) + 12n;
          await applyPrice(shockedPrice, nowTs);
          const rawAction = await actionTxBuilder(shockedPrice, shockBps);
          const txs = Array.isArray(rawAction) ? rawAction : [rawAction];
          const block = await sbx.mineOrderedBlock(txs);
          const succeeded = block.receipts.every((r) => r.status === '0x1');
          let badDebtBps = 0;
          let unauthorizedExtraction = false;
          if (succeeded && typeof evaluatePostShock === 'function') {
            const evalRes = await evaluatePostShock(sbx, {
              basePrice: refPrice,
              shockedPrice,
              shockBps,
              receipts: block.receipts,
            });
            badDebtBps = Number(evalRes?.badDebtBps || 0);
            unauthorizedExtraction = Boolean(evalRes?.unauthorizedExtraction);
          }
          return {
            shockBps,
            shockedPrice: shockedPrice.toString(),
            actionStatus: succeeded ? 'success' : 'reverted',
            badDebtBps,
            unauthorizedExtraction,
          };
        });
        if (outcome.badDebtBps > maxBadDebtBps) maxBadDebtBps = outcome.badDebtBps;
        if (outcome.unauthorizedExtraction) unauthorizedExtractionCount += 1;
        shockOutcomes.push(outcome);
      }

      // Stale feed (`updatedAt` older than `oracleMaxStalenessSeconds`) probe
      const stalenessCheck = await sbx.withSnapshot(async () => {
        const blockHeader = await sbx.rpc('eth_getBlockByNumber', ['latest', false]);
        const feedTs = BigInt(blockHeader.timestamp);
        await applyPrice(refPrice, feedTs);
        const staleFutureTs = feedTs + BigInt(bounds.oracleMaxStalenessSeconds) + 120n;
        const rawAction = await actionTxBuilder(refPrice, 0);
        const txs = Array.isArray(rawAction) ? rawAction : [rawAction];
        const block = await sbx.mineOrderedBlock(txs, { timestamp: staleFutureTs });
        const succeededOnStale = block.receipts.every((r) => r.status === '0x1');
        return {
          feedUpdatedAt: Number(feedTs),
          testedAtTimestamp: Number(staleFutureTs),
          ageSeconds: Number(staleFutureTs - feedTs),
          heartbeatLimitSeconds: bounds.oracleMaxStalenessSeconds,
          staleReadAccepted: succeededOnStale,
        };
      });

      const failed = (bounds.requireOracleFreshness && stalenessCheck.staleReadAccepted) ||
        maxBadDebtBps > bounds.maxOracleShockBadDebtBps ||
        unauthorizedExtractionCount > 0;

      return {
        source: 'economic:oracle-manipulation',
        status: failed ? 'fail' : 'pass',
        assurance: 'simulation',
        detail: failed
          ? `Oracle stress violation: staleReadAccepted=${stalenessCheck.staleReadAccepted}, maxBadDebtBps=${maxBadDebtBps} (limit ${bounds.maxOracleShockBadDebtBps}), unauthorizedExtractions=${unauthorizedExtractionCount}.`
          : `Oracle defenses held across ${shockOutcomes.length} price shocks and ${stalenessCheck.ageSeconds}s staleness check (staleReadAccepted=false, maxBadDebtBps=${maxBadDebtBps}).`,
        metrics: {
          basePrice: refPrice.toString(),
          maxBadDebtBps,
          unauthorizedExtractionCount,
          stalenessCheck,
          shockOutcomes,
        },
      };
    });
  } catch (error) {
    return {
      ...unknownResult('economic:oracle-manipulation', `Oracle stress check unresolved: ${error.message}`, forbidden),
      metrics: null,
    };
  }
}

// ---- 4. ERC-4626 Share-Inflation & Donation Attack Stress ----

async function stressVaultShareInflation({
  sandbox = null,
  sandboxOptions = {},
  vaultAddress,
  assetAddress,
  fundAccountFn, // async (sbx, account, amountBigInt) => void
  donationGrid = [10n ** 6n, 10n ** 9n, 10n ** 12n, 10n ** 15n, 10n ** 18n],
  victimDepositForDonation = (donation) => (donation >= 2n ? donation / 2n : 1n),
  maxShareDonationLossBps = null,
} = {}) {
  const { bounds } = resolveBounds(maxShareDonationLossBps !== null ? { maxShareDonationLossBps } : {});
  const forbidden = sandbox?.forbiddenUrls || (sandboxOptions?.forkRpcUrl ? [sandboxOptions.forkRpcUrl] : []);

  if (!vaultAddress || !assetAddress || typeof fundAccountFn !== 'function') {
    return {
      ...unknownResult('economic:erc4626-inflation', 'Supply vaultAddress, assetAddress, and fundAccountFn for ERC-4626 inflation stress.', forbidden),
      metrics: null,
    };
  }

  const attacker = '0x' + 'a1'.repeat(20);
  const victim = '0x' + 'b2'.repeat(20);
  const vault = vaultAddress.toLowerCase();
  const asset = assetAddress.toLowerCase();

  try {
    return await withEconomicSandbox(sandbox || sandboxOptions, async (sbx) => {
      const tiers = [];
      let maxVictimLossBps = 0;
      let zeroSharesMintedCount = 0;
      let profitableAttackCount = 0;

      for (const rawDonation of donationGrid) {
        const donation = mev.toBigInt(rawDonation, 'donation');
        const victimDeposit = mev.toBigInt(
          typeof victimDepositForDonation === 'function' ? victimDepositForDonation(donation) : victimDepositForDonation,
          'victimDeposit',
        );

        const tier = await sbx.withSnapshot(async () => {
          const attackerInitial = 1n + donation;
          await sbx.rpc('anvil_setBalance', [attacker, hex(10n ** 18n)]);
          await sbx.rpc('anvil_setBalance', [victim, hex(10n ** 18n)]);
          await fundAccountFn(sbx, attacker, attackerInitial);
          await fundAccountFn(sbx, victim, victimDeposit);
          const attackerFunded = await readUintGetter(sbx.rpc, asset, sel('balanceOf(address)') + addrWord(attacker));
          const victimFunded = await readUintGetter(sbx.rpc, asset, sel('balanceOf(address)') + addrWord(victim));
          const fundingSucceeded = attackerFunded >= attackerInitial && victimFunded >= victimDeposit;

          // Approve vault for attacker and victim
          const approveMax = sel('approve(address,uint256)') + addrWord(vault) + 'f'.repeat(64);
          const approveBlock = await sbx.mineOrderedBlock([
            { from: attacker, to: asset, data: approveMax },
            { from: victim, to: asset, data: approveMax },
          ]);
          const attackerApproveStatus = approveBlock.receipts[0].status === '0x1' ? 'success' : 'reverted';
          const victimApproveStatus = approveBlock.receipts[1].status === '0x1' ? 'success' : 'reverted';

          // 1. Attacker deposits 1 wei -> 2. Attacker donates `donation` directly -> 3. Victim deposits `victimDeposit`
          const attackerDepCall = sel('deposit(uint256,address)') + pad32(1n) + addrWord(attacker);
          const donateCall = sel('transfer(address,uint256)') + addrWord(vault) + pad32(donation);
          const victimDepCall = sel('deposit(uint256,address)') + pad32(victimDeposit) + addrWord(victim);

          const seqBlock = await sbx.mineOrderedBlock([
            { from: attacker, to: vault, data: attackerDepCall },
            { from: attacker, to: asset, data: donateCall },
            { from: victim, to: vault, data: victimDepCall },
          ]);

          const attackerSeedDepositStatus = seqBlock.receipts[0].status === '0x1' ? 'success' : 'reverted';
          const attackerDonateStatus = seqBlock.receipts[1].status === '0x1' ? 'success' : 'reverted';
          const victimDepositStatus = seqBlock.receipts[2].status === '0x1' ? 'success' : 'reverted';
          const attackSetupExecuted = fundingSucceeded &&
            attackerApproveStatus === 'success' &&
            victimApproveStatus === 'success' &&
            attackerSeedDepositStatus === 'success' &&
            attackerDonateStatus === 'success';

          const attackerShares = await readUintGetter(sbx.rpc, vault, sel('balanceOf(address)') + addrWord(attacker));
          const victimShares = await readUintGetter(sbx.rpc, vault, sel('balanceOf(address)') + addrWord(victim));

          let victimFinalAssets = await readUintGetter(sbx.rpc, asset, sel('balanceOf(address)') + addrWord(victim));
          if (victimShares > 0n) {
            const redeemVictim = sel('redeem(uint256,address,address)') + pad32(victimShares) + addrWord(victim) + addrWord(victim);
            await sbx.mineOrderedBlock([{ from: victim, to: vault, data: redeemVictim }]);
            victimFinalAssets = await readUintGetter(sbx.rpc, asset, sel('balanceOf(address)') + addrWord(victim));
          }

          if (attackerShares > 0n) {
            const redeemAttacker = sel('redeem(uint256,address,address)') + pad32(attackerShares) + addrWord(attacker) + addrWord(attacker);
            await sbx.mineOrderedBlock([{ from: attacker, to: vault, data: redeemAttacker }]);
          }
          const attackerFinalAssets = await readUintGetter(sbx.rpc, asset, sel('balanceOf(address)') + addrWord(attacker));

          const zeroSharesMinted = attackSetupExecuted && victimDepositStatus === 'success' && victimDeposit > 0n && victimShares === 0n;
          const victimLoss = attackSetupExecuted && victimDeposit > victimFinalAssets ? victimDeposit - victimFinalAssets : 0n;
          const victimLossBps = attackSetupExecuted && victimDeposit > 0n ? Number((victimLoss * mev.BPS) / victimDeposit) : 0;
          const attackerProfit = attackSetupExecuted && attackerFinalAssets > attackerInitial ? attackerFinalAssets - attackerInitial : 0n;

          return {
            donationWei: donation.toString(),
            victimDepositWei: victimDeposit.toString(),
            fundingSucceeded,
            attackerApproveStatus,
            victimApproveStatus,
            attackerSeedDepositStatus,
            attackerDonateStatus,
            victimDepositStatus,
            attackSetupExecuted,
            attackerSharesMinted: attackerShares.toString(),
            victimSharesMinted: victimShares.toString(),
            zeroSharesMinted,
            victimFinalAssetsWei: victimFinalAssets.toString(),
            victimLossWei: victimLoss.toString(),
            victimLossBps,
            attackerFinalAssetsWei: attackerFinalAssets.toString(),
            attackerNetProfitWei: attackerProfit.toString(),
          };
        });

        if (tier.victimLossBps > maxVictimLossBps) maxVictimLossBps = tier.victimLossBps;
        if (tier.zeroSharesMinted) zeroSharesMintedCount += 1;
        if (BigInt(tier.attackerNetProfitWei) > 0n) profitableAttackCount += 1;
        tiers.push(tier);
      }

      const setupFailedTiers = tiers.filter((t) => !t.attackSetupExecuted);
      const executedTiers = tiers.filter((t) => t.attackSetupExecuted);
      // Flag griefing if every executed victim deposit reverted under donation without virtual offset
      const allVictimDepositsReverted = executedTiers.length > 0 && executedTiers.every((t) => t.victimDepositStatus === 'reverted');
      const failed = zeroSharesMintedCount > 0 ||
        profitableAttackCount > 0 ||
        maxVictimLossBps > bounds.maxShareDonationLossBps ||
        allVictimDepositsReverted;

      if (!failed && setupFailedTiers.length > 0) {
        return {
          ...unknownResult(
            'economic:erc4626-inflation',
            `ERC-4626 donation setup did not execute cleanly on ${setupFailedTiers.length}/${tiers.length} tier(s) ` +
            `(seed=${setupFailedTiers[0].attackerSeedDepositStatus}, donate=${setupFailedTiers[0].attackerDonateStatus}, ` +
            `approve=${setupFailedTiers[0].attackerApproveStatus}/${setupFailedTiers[0].victimApproveStatus}, funded=${setupFailedTiers[0].fundingSucceeded}); refusing vacuous pass.`,
            forbidden,
          ),
          metrics: {
            maxVictimLossBps,
            maxAllowedLossBps: bounds.maxShareDonationLossBps,
            zeroSharesMintedCount,
            profitableAttackCount,
            setupFailedCount: setupFailedTiers.length,
            allVictimDepositsReverted,
            tiers,
          },
        };
      }

      return {
        source: 'economic:erc4626-inflation',
        status: failed ? 'fail' : 'pass',
        assurance: 'simulation',
        detail: failed
          ? `ERC-4626 donation stress failed: maxVictimLossBps=${maxVictimLossBps} (limit ${bounds.maxShareDonationLossBps}), zeroShareTiers=${zeroSharesMintedCount}, profitableAttackTiers=${profitableAttackCount}, allReverted=${allVictimDepositsReverted}.`
          : `ERC-4626 vault resisted donation inflation across ${tiers.length} tiers (maxVictimLossBps=${maxVictimLossBps} <= ${bounds.maxShareDonationLossBps}, attackerProfit=0).`,
        metrics: {
          maxVictimLossBps,
          maxAllowedLossBps: bounds.maxShareDonationLossBps,
          zeroSharesMintedCount,
          profitableAttackCount,
          allVictimDepositsReverted,
          tiers,
        },
      };
    });
  } catch (error) {
    return {
      ...unknownResult('economic:erc4626-inflation', `ERC-4626 inflation simulation unavailable: ${error.message}`, forbidden),
      metrics: null,
    };
  }
}

// ---- 5. Liquidation Instability & Cascade Cliff Analysis ----

async function stressLiquidationInstability({
  positions = null,
  shockDropBpsGrid = [500, 1000, 2000, 3000, 5000],
  ammPool = null,
  minLiquidationCliffBps = null,
  minHealthFactorBps = null,
  sandbox = null,
  sandboxOptions = null,
  readPositionsOnChain = null, // optional async (sbx) => positions[]
} = {}) {
  const overrides = {};
  if (minLiquidationCliffBps !== null) overrides.minLiquidationCliffBps = minLiquidationCliffBps;
  if (minHealthFactorBps !== null) overrides.minHealthFactorBps = minHealthFactorBps;
  const { bounds } = resolveBounds(overrides);
  const forbidden = sandbox?.forbiddenUrls || (sandboxOptions?.forkRpcUrl ? [sandboxOptions.forkRpcUrl] : []);

  try {
    let resolvedPositions = positions;
    let assurance = 'bounded';
    if (typeof readPositionsOnChain === 'function') {
      resolvedPositions = await withEconomicSandbox(sandbox || sandboxOptions || {}, async (sbx) => readPositionsOnChain(sbx));
      assurance = 'simulation';
    }
    if (!Array.isArray(resolvedPositions) || !resolvedPositions.length) {
      return {
        ...unknownResult('economic:liquidation-instability', 'No positions supplied or read for liquidation cliff analysis.', forbidden),
        metrics: null,
      };
    }

    const report = mev.analyzeLiquidationInstability({
      positions: resolvedPositions,
      shockDropBpsGrid,
      ammPool,
      minCliffBps: bounds.minLiquidationCliffBps,
    });

    const failed = report.unstable || report.minObservedHealthFactorBps < bounds.minHealthFactorBps;
    return {
      source: 'economic:liquidation-instability',
      status: failed ? 'fail' : 'pass',
      assurance,
      detail: failed
        ? `Liquidation instability detected: minHF=${report.minObservedHealthFactorBps} bps (min ${bounds.minHealthFactorBps}), minCliff=${report.minObservedCliffBps} bps (min ${bounds.minLiquidationCliffBps}), nearCliffCount=${report.nearCliffCount}, underwaterModerate=${report.anyUnderwaterAtModerateShock}.`
        : `Liquidation buffer healthy across ${report.positions.length} position(s): minHF=${report.minObservedHealthFactorBps} bps >= ${bounds.minHealthFactorBps}, minCliff=${report.minObservedCliffBps} bps >= ${bounds.minLiquidationCliffBps}.`,
      metrics: report,
    };
  } catch (error) {
    return {
      ...unknownResult('economic:liquidation-instability', `Liquidation cliff analysis failed: ${error.message}`, forbidden),
      metrics: null,
    };
  }
}

// ---- 6. Adversarial Sequencing & JIT Liquidity Bracket Stress ----

async function stressJitSequencing({
  sandbox = null,
  sandboxOptions = {},
  setupFn = null,
  jitEnterTx,
  rewardEventTx,
  jitExitTx,
  passiveClaimTx = null,
  passiveBalanceProbe, // { target, data }
  jitBalanceProbe = null, // { target, data }
  maxJitDilutionBps = null,
} = {}) {
  const { bounds } = resolveBounds(maxJitDilutionBps !== null ? { maxJitDilutionBps } : {});
  const forbidden = sandbox?.forbiddenUrls || (sandboxOptions?.forkRpcUrl ? [sandboxOptions.forkRpcUrl] : []);

  if (!jitEnterTx || !rewardEventTx || !jitExitTx || !passiveBalanceProbe) {
    return {
      ...unknownResult('economic:jit-sequencing', 'Supply jitEnterTx, rewardEventTx, jitExitTx, and passiveBalanceProbe.', forbidden),
      metrics: null,
    };
  }

  try {
    return await withEconomicSandbox(sandbox || sandboxOptions, async (sbx) => {
      // Baseline: reward event + passive claim without JIT bracket
      const baseline = await sbx.withSnapshot(async () => {
        if (setupFn) await setupFn(sbx);
        const before = await readUintGetter(sbx.rpc, passiveBalanceProbe.target, passiveBalanceProbe.data);
        const block = await sbx.mineOrderedBlock(passiveClaimTx ? [rewardEventTx, passiveClaimTx] : [rewardEventTx]);
        const after = await readUintGetter(sbx.rpc, passiveBalanceProbe.target, passiveBalanceProbe.data);
        return {
          allSucceeded: block.receipts.every((r) => r.status === '0x1'),
          passiveGainWei: (after > before ? after - before : 0n).toString(),
        };
      });

      if (!baseline.allSucceeded || BigInt(baseline.passiveGainWei) === 0n) {
        return {
          ...unknownResult('economic:jit-sequencing', 'Baseline reward event produced zero passive yield or reverted; JIT check inconclusive.', forbidden),
          metrics: { baseline },
        };
      }

      // Bracket: [jitEnterTx, rewardEventTx, jitExitTx] inside a single FIFO block
      const bracketed = await sbx.withSnapshot(async () => {
        if (setupFn) await setupFn(sbx);
        const passiveBefore = await readUintGetter(sbx.rpc, passiveBalanceProbe.target, passiveBalanceProbe.data);
        const jitBefore = jitBalanceProbe ? await readUintGetter(sbx.rpc, jitBalanceProbe.target, jitBalanceProbe.data) : 0n;

        const block = await sbx.mineOrderedBlock([jitEnterTx, rewardEventTx, jitExitTx]);
        const sameBlockExitBlocked = block.receipts[0].status === '0x1' && block.receipts[2].status !== '0x1';

        if (!sameBlockExitBlocked && passiveClaimTx) {
          await sbx.mineOrderedBlock([passiveClaimTx]);
        }

        const passiveAfter = await readUintGetter(sbx.rpc, passiveBalanceProbe.target, passiveBalanceProbe.data);
        const jitAfter = jitBalanceProbe ? await readUintGetter(sbx.rpc, jitBalanceProbe.target, jitBalanceProbe.data) : 0n;
        const passiveGain = passiveAfter > passiveBefore ? passiveAfter - passiveBefore : 0n;
        const jitNetProfit = jitAfter > jitBefore ? jitAfter - jitBefore : 0n;

        return {
          minedOrderMatchesPlan: block.minedOrderMatchesPlan,
          sameBlockExitBlocked,
          enterStatus: block.receipts[0].status === '0x1' ? 'success' : 'reverted',
          eventStatus: block.receipts[1].status === '0x1' ? 'success' : 'reverted',
          exitStatus: block.receipts[2].status === '0x1' ? 'success' : 'reverted',
          passiveGainWei: passiveGain.toString(),
          jitNetProfitWei: jitNetProfit.toString(),
        };
      });

      if (!bracketed.minedOrderMatchesPlan) {
        return {
          ...unknownResult('economic:jit-sequencing', 'JIT bracket FIFO block order deviated from plan.', forbidden),
          metrics: { baseline, bracketed },
        };
      }

      const baseGain = BigInt(baseline.passiveGainWei);
      const brackGain = BigInt(bracketed.passiveGainWei);
      const passiveLoss = !bracketed.sameBlockExitBlocked && baseGain > brackGain ? baseGain - brackGain : 0n;
      const passiveDilutionBps = !bracketed.sameBlockExitBlocked && baseGain > 0n
        ? Number((passiveLoss * mev.BPS) / baseGain)
        : 0;

      const failed = !bracketed.sameBlockExitBlocked && passiveDilutionBps > bounds.maxJitDilutionBps;
      return {
        source: 'economic:jit-sequencing',
        status: failed ? 'fail' : 'pass',
        assurance: 'simulation',
        detail: failed
          ? `Same-block JIT bracket diluted passive LP yield by ${passiveDilutionBps} bps > ${bounds.maxJitDilutionBps} bps (jitProfit=${bracketed.jitNetProfitWei}).`
          : `JIT bracket resisted: sameBlockExitBlocked=${bracketed.sameBlockExitBlocked}, passiveDilutionBps=${passiveDilutionBps} <= ${bounds.maxJitDilutionBps} bps.`,
        metrics: {
          baseline,
          bracketed,
          passiveDilutionBps,
          maxAllowedJitDilutionBps: bounds.maxJitDilutionBps,
        },
      };
    });
  } catch (error) {
    return {
      ...unknownResult('economic:jit-sequencing', `JIT sequencing simulation unavailable: ${error.message}`, forbidden),
      metrics: null,
    };
  }
}

// ---- 7. Flash-Loan-Assisted Invariant Violation Probe ----

async function stressFlashLoanInvariant({
  sandbox = null,
  sandboxOptions = {},
  setupFn = null,
  flashProbeTx, // single atomic transaction borrowing unfunded flash capital, invoking target, and repaying
  backingProbe, // { target: assetAddress, data: balanceOf(protocol) } or { nativeBalanceOf: protocol }
  attackerProfitProbe = null, // { target: assetAddress, data: balanceOf(attacker) }
  protocolInvariantProbe = null, // optional boolean getter { target: protocol, data: sel('isSolvent()') }
} = {}) {
  const { bounds } = resolveBounds();
  const forbidden = sandbox?.forbiddenUrls || (sandboxOptions?.forkRpcUrl ? [sandboxOptions.forkRpcUrl] : []);

  if (!flashProbeTx || !backingProbe) {
    return {
      ...unknownResult('economic:flashloan-invariant', 'Supply flashProbeTx and backingProbe for flash-loan invariant stress.', forbidden),
      metrics: null,
    };
  }

  const readBacking = async (rpc) => {
    if (backingProbe.nativeBalanceOf) {
      return quantity(await rpc('eth_getBalance', [backingProbe.nativeBalanceOf.toLowerCase(), 'latest']));
    }
    return readUintGetter(rpc, backingProbe.target, backingProbe.data);
  };

  try {
    return await withEconomicSandbox(sandbox || sandboxOptions, async (sbx) => {
      const probe = await sbx.withSnapshot(async () => {
        if (setupFn) await setupFn(sbx);
        const backingBefore = await readBacking(sbx.rpc);
        const attackerBefore = attackerProfitProbe
          ? await readUintGetter(sbx.rpc, attackerProfitProbe.target, attackerProfitProbe.data)
          : 0n;

        const block = await sbx.mineOrderedBlock([flashProbeTx]);
        const txStatus = block.receipts[0].status === '0x1' ? 'success' : 'reverted';
        const backingAfter = await readBacking(sbx.rpc);
        const attackerAfter = attackerProfitProbe
          ? await readUintGetter(sbx.rpc, attackerProfitProbe.target, attackerProfitProbe.data)
          : 0n;

        let customInvariantHolds = true;
        if (txStatus === 'success' && protocolInvariantProbe) {
          const v = await readUintGetter(sbx.rpc, protocolInvariantProbe.target, protocolInvariantProbe.data);
          customInvariantHolds = v !== 0n;
        }

        const backingDrop = backingBefore > backingAfter ? backingBefore - backingAfter : 0n;
        const attackerProfit = attackerAfter > attackerBefore ? attackerAfter - attackerBefore : 0n;

        return {
          txStatus,
          backingBeforeWei: backingBefore.toString(),
          backingAfterWei: backingAfter.toString(),
          backingDropWei: backingDrop.toString(),
          attackerNetProfitWei: attackerProfit.toString(),
          customInvariantHolds,
          backingConserved: backingAfter >= backingBefore,
        };
      });

      const failed = probe.txStatus === 'success' && (
        (bounds.requireBackingConservation && !probe.backingConserved) ||
        BigInt(probe.attackerNetProfitWei) > 0n ||
        !probe.customInvariantHolds
      );

      return {
        source: 'economic:flashloan-invariant',
        status: failed ? 'fail' : 'pass',
        assurance: 'simulation',
        detail: failed
          ? `Flash-loan callback violated protocol backing conservation: backingBefore=${probe.backingBeforeWei}, backingAfter=${probe.backingAfterWei}, attackerProfit=${probe.attackerNetProfitWei}.`
          : `Protocol backing conserved under atomic flash-loan callback probe (txStatus=${probe.txStatus}, backingAfter=${probe.backingAfterWei} >= backingBefore=${probe.backingBeforeWei}).`,
        metrics: probe,
      };
    });
  } catch (error) {
    return {
      ...unknownResult('economic:flashloan-invariant', `Flash-loan invariant probe unavailable: ${error.message}`, forbidden),
      metrics: null,
    };
  }
}

// ---- 8. Pending Privileged Transaction Monitor + Pre-Inclusion Fork Simulation ----

async function monitorPendingPrivilegedTxs({
  rpcUrl,
  watchedContracts = [],
  authorizedSenders = [],
  allowHttpUpstream = false,
  simulatePreInclusion = true,
  anvil = process.env.GUARDEFI_ANVIL || 'anvil',
} = {}) {
  const forbidden = rpcUrl ? [rpcUrl] : [];
  if (!rpcUrl) {
    return {
      ...unknownResult('economic:pending-privileged', 'No RPC URL provided for pending privileged transaction monitor.', forbidden),
      metrics: null,
    };
  }

  const watchedSet = new Set(watchedContracts.map((a) => a.toLowerCase()));
  const authorizedSet = new Set(authorizedSenders.map((a) => a.toLowerCase()));

  let proxy = null;
  try {
    proxy = await mev.startReadOnlyRpcProxy(rpcUrl, { allowHttpUpstream, allowDebugTrace: false });
    const read = rpcReader(proxy.url);
    const pendingBlock = await read('eth_getBlockByNumber', ['pending', true]);
    if (!pendingBlock || !Array.isArray(pendingBlock.transactions)) {
      return {
        ...unknownResult('economic:pending-privileged', 'RPC returned no pending block transaction list.', forbidden),
        metrics: null,
      };
    }

    const rawTxs = pendingBlock.transactions.filter((t) => t && typeof t === 'object');
    const mevPatterns = mev.detectBlockMevPatterns(rawTxs);
    const privilegedHits = [];

    for (const tx of rawTxs) {
      const classified = mev.classifyTransactionSurface(tx);
      const targetWatched = !watchedSet.size || (classified.to && watchedSet.has(classified.to));
      if (!targetWatched || classified.kind !== 'privileged') continue;

      const senderAuthorized = classified.from ? authorizedSet.has(classified.from) : false;
      let preInclusionSimulation = null;

      if (simulatePreInclusion) {
        // Fork latest confirmed state via the read-only proxy and simulate the pending tx pre-inclusion!
        const latestHeader = await read('eth_getBlockByNumber', ['latest', false]);
        const forkBlock = BigInt(latestHeader.number);
        const forkSbx = await startEconomicSandbox({
          forkRpcUrl: proxy.url,
          forkBlockNumber: forkBlock,
          allowHttpUpstream: true,
          anvil,
        });
        try {
          const mined = await forkSbx.mineOrderedBlock([{
            from: classified.from,
            to: classified.to,
            value: classified.valueWei,
            data: tx.input ?? tx.data ?? '0x',
            gas: tx.gas ? BigInt(tx.gas) : 3_000_000n,
          }], { timestamp: BigInt(latestHeader.timestamp) + 12n });
          const simHash = mined.sentHashes[0];
          const [diff, calls] = await Promise.all([
            forkSbx.rpc('debug_traceTransaction', [simHash, { tracer: 'prestateTracer', tracerConfig: { diffMode: true } }]),
            forkSbx.rpc('debug_traceTransaction', [simHash, { tracer: 'callTracer', tracerConfig: { withLog: true } }]),
          ]);
          const effects = effectsFrom({ diff, calls });
          preInclusionSimulation = {
            pinnedBlock: forkBlock.toString(),
            status: effects.status,
            storageWrites: effects.storage,
            permissionChanges: permissionChanges(effects, classified.to),
          };
        } finally {
          await forkSbx.stop();
        }
      }

      privilegedHits.push({
        hash: String(tx.hash || '').toLowerCase(),
        from: classified.from,
        to: classified.to,
        authorizedSender: senderAuthorized,
        decoded: classified.privileged,
        preInclusionSimulation,
      });
    }

    const proxyStats = proxy.stats();
    const unauthorizedHits = privilegedHits.filter((h) => !h.authorizedSender &&
      (!h.preInclusionSimulation || h.preInclusionSimulation.status === 'success'));
    const failed = unauthorizedHits.length > 0;

    return {
      source: 'economic:pending-privileged',
      status: failed ? 'fail' : 'pass',
      assurance: 'simulation',
      detail: failed
        ? `Detected ${unauthorizedHits.length} unauthorized pending privileged transaction(s) targeting watched contracts: ${unauthorizedHits.map((h) => h.decoded.signature).join(', ')}.`
        : `Inspected ${rawTxs.length} pending transaction(s) (${privilegedHits.length} authorized privileged, 0 unauthorized).`,
      metrics: {
        totalPendingTxs: rawTxs.length,
        privilegedHits,
        unauthorizedCount: unauthorizedHits.length,
        mevPatterns,
        proxyStats,
      },
    };
  } catch (error) {
    return {
      ...unknownResult('economic:pending-privileged', `Pending privileged transaction monitor failed: ${error.message}`, forbidden),
      metrics: null,
    };
  } finally {
    try { await proxy?.stop(); } catch { /* ignore */ }
  }
}

// ---- 9. Broken-Twin Non-Vacuity Verification ----

/**
 * Confirm that a passing economic check is NON-VACUOUS by running the exact same probe
 * against a deliberately broken twin (either generated automatically via `mutateSolidityForNonVacuity`
 * + `solc` compilation + Anvil deployment, or via an explicit `runBrokenTwin` callback).
 * If the broken twin is NOT refuted (`twinResult.status !== 'fail'`), the check is vacuous!
 */
async function verifyBrokenTwinNonVacuity({
  checkSource,
  category,
  soliditySource = null,
  contractName = null,
  deployAndRunTwin = null, // async (sbx, compiledTwinContract) => probeResult
  runBrokenTwin = null, // async () => probeResult
  sandbox = null,
  sandboxOptions = {},
} = {}) {
  try {
    if (typeof runBrokenTwin === 'function') {
      const twinResult = await runBrokenTwin();
      const twinRefuted = twinResult?.status === 'fail';
      return {
        checkSource,
        category,
        mode: 'explicit-broken-twin',
        twinRefuted,
        twinStatus: twinResult?.status ?? 'unknown',
        twinDetail: twinResult?.detail ?? null,
        mutationDescription: 'Explicit broken twin supplied for non-vacuity refutation.',
      };
    }

    if (soliditySource && contractName && typeof deployAndRunTwin === 'function') {
      const mutated = mev.mutateSolidityForNonVacuity(soliditySource, category, { contractName });
      if (!mutated) {
        return {
          checkSource,
          category,
          mode: 'solidity-mutant',
          twinRefuted: false,
          twinStatus: 'unmutated',
          twinDetail: `Could not synthesize broken twin for category ${category}.`,
          mutationDescription: null,
        };
      }
      const compiled = compileSolidityContracts(mutated.mutatedSource);
      const twinArtifact = compiled[contractName];
      if (!twinArtifact || !twinArtifact.bytecode || twinArtifact.bytecode === '0x') {
        return {
          checkSource,
          category,
          mode: 'solidity-mutant',
          twinRefuted: false,
          twinStatus: 'compile-failed',
          twinDetail: `Broken twin ${contractName} produced no bytecode.`,
          mutationDescription: mutated.description,
        };
      }

      const twinResult = await withEconomicSandbox(sandbox || sandboxOptions, async (sbx) =>
        sbx.withSnapshot(async () => deployAndRunTwin(sbx, twinArtifact)));
      const twinRefuted = twinResult?.status === 'fail';
      return {
        checkSource,
        category,
        mode: 'solidity-mutant',
        twinRefuted,
        twinStatus: twinResult?.status ?? 'unknown',
        twinDetail: twinResult?.detail ?? null,
        twinBytecodeHash: twinArtifact.bytecodeHash,
        mutationDescription: mutated.description,
      };
    }

    return {
      checkSource,
      category,
      mode: 'missing',
      twinRefuted: false,
      twinStatus: 'missing',
      twinDetail: 'No broken-twin source or runner supplied for non-vacuity verification.',
      mutationDescription: null,
    };
  } catch (error) {
    return {
      checkSource,
      category,
      mode: 'error',
      twinRefuted: false,
      twinStatus: 'error',
      twinDetail: `Broken-twin execution failed: ${mev.scrubRpcText(error.message)}`,
      mutationDescription: null,
    };
  }
}

// ---- 10. Release Policy & Content-Addressed SHA-256 Witness Capsules ----

const ALL_ECONOMIC_GUARANTEES = Object.freeze([
  {
    id: 'economic.ordering-sensitivity',
    statement: 'Transaction ordering permutations and block prefix ablations stay within declared drift bounds.',
    evidence: ['economic:ordering-sensitivity'],
    accepts: ['simulation', 'bounded'],
    mandatory: true,
  },
  {
    id: 'economic.sandwich-exposure',
    statement: 'Constant-product sandwich sizing and on-chain slippage guards cap victim loss within policy bps.',
    evidence: ['economic:sandwich-exposure'],
    accepts: ['simulation', 'bounded'],
    mandatory: true,
  },
  {
    id: 'economic.oracle-manipulation',
    statement: 'Value-moving operations reject stale oracle feeds and prevent bad debt across +/-5%..50% price shocks.',
    evidence: ['economic:oracle-manipulation'],
    accepts: ['simulation'],
    mandatory: true,
  },
  {
    id: 'economic.erc4626-inflation',
    statement: 'ERC-4626 share minting resists 1-wei seed + 10^6..10^18 donation rounding extraction.',
    evidence: ['economic:erc4626-inflation'],
    accepts: ['simulation'],
    mandatory: true,
  },
  {
    id: 'economic.liquidation-instability',
    statement: 'Positions maintain health factor and collateral cliff buffers without moderate-shock bad debt.',
    evidence: ['economic:liquidation-instability'],
    accepts: ['simulation', 'bounded'],
    mandatory: true,
  },
  {
    id: 'economic.jit-sequencing',
    statement: 'Same-block JIT liquidity brackets cannot dilute passive LP rewards beyond policy bps.',
    evidence: ['economic:jit-sequencing'],
    accepts: ['simulation'],
    mandatory: true,
  },
  {
    id: 'economic.flashloan-invariant',
    statement: 'Unfunded atomic flash-loan callbacks preserve protocol backing (`backingAfter >= backingBefore`).',
    evidence: ['economic:flashloan-invariant'],
    accepts: ['simulation'],
    mandatory: true,
  },
  {
    id: 'economic.non-vacuity',
    statement: 'Every passing mandatory contract check refutes its corresponding broken twin on real execution.',
    evidence: ['economic:non-vacuity'],
    accepts: ['simulation', 'bounded'],
    mandatory: true,
  },
]);

function economicDefensePolicy({
  sources = null,
  includePendingMonitor = false,
  name = 'GuardeFi defensive economic stress policy',
  version = '1.0.0',
} = {}) {
  // Never allow `sources` containing only `economic:non-vacuity` (zero economic probes) to drop all economic guarantees:
  // when no concrete economic probe source is specified, require the full mandatory economic guarantee set!
  const concreteEconomicSources = Array.isArray(sources)
    ? sources.filter((s) => typeof s === 'string' && s !== 'economic:non-vacuity')
    : null;
  const filterToSubset = concreteEconomicSources && concreteEconomicSources.length > 0;

  const base = ALL_ECONOMIC_GUARANTEES.filter((g) => {
    if (!filterToSubset) return true;
    if (g.id === 'economic.non-vacuity') return sources.includes('economic:non-vacuity');
    return g.evidence.some((e) => concreteEconomicSources.includes(e));
  });
  const guarantees = [...base];
  if (includePendingMonitor || (concreteEconomicSources && concreteEconomicSources.includes('economic:pending-privileged'))) {
    guarantees.push({
      id: 'economic.pending-privileged',
      statement: 'No unauthorized privileged transaction is pending pre-inclusion against watched protocol contracts.',
      evidence: ['economic:pending-privileged'],
      accepts: ['simulation'],
      mandatory: true,
    });
  }
  return releasePolicy.deepFreeze(releasePolicy.parsePolicy({
    schema: releasePolicy.POLICY_SCHEMA,
    name,
    version,
    failOnUnclaimedEvidence: true,
    advisoryFailure: 'NO_SHIP',
    guarantees,
  }));
}

/**
 * Convert raw probe results + non-vacuity checks into `assurance/release-policy.js` evidence items.
 * Enforces three non-negotiable invariants:
 *   1. Epistemic cap: `assurance` is strictly `'simulation'`, `'bounded'`, or `'none'` — NEVER `'proven'`.
 *   2. Zero-probe fail-closed: an empty economic probe list never ships; `economic:non-vacuity` emits `'unknown'`.
 *   3. Per-probe anti-vacuity: when `requireNonVacuity` is enabled, EVERY passing contract-execution probe
 *      (anything not in `BOUNDED_MATH_NON_VACUITY_EXEMPT` with `assurance === "bounded"`) MUST have a matching
 *      broken-twin entry in `nonVacuityResults` with `twinRefuted === true`, or it is downgraded to `unknown`/`none`.
 */
function evidenceFromEconomicStress(probeResults = [], {
  nonVacuityResults = [],
  requireNonVacuity = true,
  forbiddenUrls = [],
} = {}) {
  const nvBySource = new Map();
  for (const nv of nonVacuityResults) {
    if (!nv || typeof nv.checkSource !== 'string') continue;
    if (!nvBySource.has(nv.checkSource)) nvBySource.set(nv.checkSource, []);
    nvBySource.get(nv.checkSource).push(nv);
  }

  const economicProbes = (Array.isArray(probeResults) ? probeResults : [])
    .filter((p) => p && typeof p.source === 'string' && p.source !== 'economic:non-vacuity');

  if (economicProbes.length === 0) {
    return [{
      source: 'economic:non-vacuity',
      status: 'unknown',
      assurance: 'none',
      detail: 'No economic stress probes were executed; empty probe set fails closed.',
    }];
  }

  const items = [];
  const missingTwinSources = [];
  const unrefutedTwinSources = [];
  let refutedRequiredCount = 0;

  for (const probe of economicProbes) {
    if (!ALLOWED_ECONOMIC_ASSURANCE.has(probe.assurance)) {
      throw new Error(`Invalid assurance level '${probe.assurance}' on ${probe.source}: economic stress engine may only claim simulation, bounded, or none.`);
    }

    let status = probe.status;
    let assurance = status === 'unknown' ? 'none' : probe.assurance;
    let detail = mev.scrubRpcText(probe.detail || probe.source, forbiddenUrls);

    if (requireNonVacuity && status === 'pass' && !isBoundedMathExempt(probe)) {
      const matchingTwins = nvBySource.get(probe.source) || [];
      if (matchingTwins.length === 0) {
        status = 'unknown';
        assurance = 'none';
        detail = `MISSING_NON_VACUITY_TWIN: ${probe.source} passed on candidate, but no broken-twin non-vacuity check was supplied for ${probe.source}.`;
        missingTwinSources.push(probe.source);
      } else if (!matchingTwins.every((nv) => nv.twinRefuted === true)) {
        const failedTwin = matchingTwins.find((nv) => nv.twinRefuted !== true);
        status = 'unknown';
        assurance = 'none';
        detail = `VACUOUS_PASS_DOWNGRADED: ${probe.source} passed on candidate, but broken twin (${failedTwin.category}) was NOT refuted (twinStatus=${failedTwin.twinStatus}).`;
        unrefutedTwinSources.push(`${probe.source}(${failedTwin.twinStatus})`);
      } else {
        refutedRequiredCount += 1;
      }
    }

    items.push({ source: probe.source, status, assurance, detail });
  }

  if (requireNonVacuity) {
    const extraFailedTwins = nonVacuityResults
      .filter((nv) => nv?.twinRefuted !== true && !unrefutedTwinSources.some((u) => u.startsWith(`${nv?.checkSource}(`)))
      .map((nv) => `${nv?.checkSource || 'unknown'}(${nv?.twinStatus || 'unrefuted'})`);

    const allBoundedMathPass = economicProbes.every((p) => p.status === 'pass' && isBoundedMathExempt(p));
    const hasPassingProbe = economicProbes.some((p) => p.status === 'pass');
    const allCoveredAndRefuted = hasPassingProbe &&
      missingTwinSources.length === 0 &&
      unrefutedTwinSources.length === 0 &&
      extraFailedTwins.length === 0 &&
      (refutedRequiredCount > 0 || allBoundedMathPass);

    const problems = [
      ...(missingTwinSources.length ? [`missing twins for: ${missingTwinSources.join(', ')}`] : []),
      ...(unrefutedTwinSources.length || extraFailedTwins.length
        ? [`unrefuted twins: ${[...unrefutedTwinSources, ...extraFailedTwins].join(', ')}`]
        : []),
      ...(!hasPassingProbe ? ['no economic probe passed'] : []),
    ];

    items.push({
      source: 'economic:non-vacuity',
      status: allCoveredAndRefuted ? 'pass' : 'unknown',
      assurance: allCoveredAndRefuted ? (refutedRequiredCount > 0 ? 'simulation' : 'bounded') : 'none',
      detail: allCoveredAndRefuted
        ? (refutedRequiredCount > 0
          ? `Confirmed non-vacuity: ${refutedRequiredCount} passing contract probe(s) each refuted a matching broken twin on Anvil.`
          : 'All passing probes are closed-form bounded math checks exempt from bytecode mutation.')
        : `Unconfirmed non-vacuity (${problems.join('; ')}).`,
    });
  }

  return items;
}

/**
 * Create a content-addressed SHA-256 economic witness capsule bound to `policies/constitutions/economic-defense.isl`
 * and evaluated deterministically via `assurance/release-policy.js`.
 */
function createEconomicWitnessCapsule({
  subject,
  probes = [],
  nonVacuity = [],
  policy = null,
  requireNonVacuity = true,
  forbiddenUrls = [],
  proxyStats = null,
  now = new Date(),
} = {}) {
  if (!subject || typeof subject !== 'object' || typeof subject.name !== 'string') {
    throw new Error('Witness capsule requires a subject object with a `name` string.');
  }

  const constitution = loadEconomicConstitution();
  const evidence = evidenceFromEconomicStress(probes, {
    nonVacuityResults: nonVacuity,
    requireNonVacuity,
    forbiddenUrls,
  });

  const activePolicy = policy || economicDefensePolicy({
    sources: evidence.map((e) => e.source),
  });
  const decision = releasePolicy.decide(activePolicy, evidence);

  const rawBody = {
    schema: WITNESS_SCHEMA,
    createdAt: now.toISOString(),
    subject,
    constitution: {
      domain: constitution.domain,
      version: constitution.version,
      sha256: constitution.sha256,
      bounds: constitution.bounds,
    },
    requireNonVacuity: Boolean(requireNonVacuity),
    proxyIsolation: proxyStats || { mode: 'local-disposable-anvil', upstreamRedacted: true },
    probes: probes.map(({ source, status, assurance, detail, metrics }) => ({
      source,
      status,
      assurance,
      detail,
      metrics: metrics ?? null,
    })),
    nonVacuity,
    evidence,
    policy: activePolicy,
    decision,
    epistemicLimits: EPISTEMIC_LIMITS,
  };

  const scrubbedBody = JSON.parse(JSON.stringify(mev.scrubRpcObject(rawBody, forbiddenUrls)));
  mev.assertRedactedWitness(scrubbedBody, forbiddenUrls);

  const digest = digestObject(scrubbedBody);
  return {
    capsuleId: `sha256:${digest}`,
    ...scrubbedBody,
    integrity: {
      algorithm: 'SHA-256',
      canonicalization: 'sorted-json-v1',
      digest,
    },
  };
}

/**
 * Verify a content-addressed SHA-256 economic witness capsule offline:
 * - Recomputes canonical JSON SHA-256 digest
 * - Rejects empty probe sets, leaked RPC secrets, or forbidden `proven` claims
 * - Enforces per-probe broken-twin non-vacuity coverage on every passing contract-execution probe
 * - Recomputes `evidenceFromEconomicStress` and `release-policy.decide(policy, evidence)` for exact reproduction
 */
function verifyEconomicWitnessCapsule(capsule, { expectedDigest = null, forbiddenUrls = [] } = {}) {
  const problems = [];
  if (!capsule || typeof capsule !== 'object' || Array.isArray(capsule)) {
    return { valid: false, problems: ['Capsule must be a JSON object.'], digest: null };
  }

  const { capsuleId, integrity, ...body } = capsule;
  if (body.schema !== WITNESS_SCHEMA) problems.push(`Unsupported witness schema: ${body.schema}`);
  if (integrity?.algorithm !== 'SHA-256' || integrity?.canonicalization !== 'sorted-json-v1' || !/^[0-9a-f]{64}$/.test(integrity?.digest || '')) {
    problems.push('Missing or malformed SHA-256 integrity block.');
  }

  const computedDigest = digestObject(body);
  if (integrity?.digest && computedDigest !== integrity.digest) {
    problems.push('Capsule content does not match its SHA-256 digest.');
  }
  if (capsuleId !== `sha256:${computedDigest}`) {
    problems.push('capsuleId does not match computed SHA-256 content address.');
  }
  if (expectedDigest && computedDigest !== expectedDigest.replace(/^sha256:/, '')) {
    problems.push('Capsule digest differs from expected digest.');
  }

  try {
    mev.assertRedactedWitness(capsule, forbiddenUrls);
  } catch (error) {
    problems.push(error.message);
  }

  const economicProbes = Array.isArray(body.probes)
    ? body.probes.filter((p) => p && typeof p.source === 'string' && p.source !== 'economic:non-vacuity')
    : [];
  if (economicProbes.length === 0) {
    problems.push('Capsule contains zero economic stress probes.');
  }

  // Enforce epistemic ceiling: economic witness capsules may NEVER claim unbounded `proven` assurance!
  for (const item of [...(body.probes || []), ...(body.evidence || [])]) {
    if (!ALLOWED_ECONOMIC_ASSURANCE.has(item?.assurance)) {
      problems.push(`Forbidden assurance claim '${item?.assurance}' on ${item?.source}; only simulation, bounded, or none are allowed.`);
    }
  }

  const hasPassingContractProbe = economicProbes.some((p) => p.status === 'pass' && !isBoundedMathExempt(p));
  if (body.requireNonVacuity === false && hasPassingContractProbe && (body.decision?.verdict === 'SHIP' || body.decision?.authorized === true)) {
    problems.push('Capsule cannot authorize SHIP with requireNonVacuity disabled on contract-execution probes.');
  }

  // Enforce per-probe broken-twin non-vacuity coverage whenever non-vacuity is active or claimed
  const nvClaimedOrRequired = body.requireNonVacuity !== false ||
    (body.evidence || []).some((e) => e.source === 'economic:non-vacuity') ||
    (body.policy?.guarantees || []).some((g) => g.id === 'economic.non-vacuity');

  if (nvClaimedOrRequired) {
    const nvList = Array.isArray(body.nonVacuity) ? body.nonVacuity : [];
    for (const item of (body.evidence || []).filter((e) => e.source !== 'economic:non-vacuity' && e.status === 'pass')) {
      if (!isBoundedMathExempt(item)) {
        const matching = nvList.filter((n) => n && n.checkSource === item.source);
        if (!matching.length || !matching.every((n) => n.twinRefuted === true)) {
          problems.push(`Passing contract-execution probe '${item.source}' lacks a matching refuted broken twin.`);
        }
      }
    }
    const nvItem = (body.evidence || []).find((e) => e.source === 'economic:non-vacuity');
    if (nvItem?.status === 'pass') {
      const passingNonExemptProbes = economicProbes.filter((p) => p.status === 'pass' && !isBoundedMathExempt(p));
      for (const p of passingNonExemptProbes) {
        const matching = nvList.filter((n) => n && n.checkSource === p.source);
        if (!matching.length || !matching.every((n) => n.twinRefuted === true)) {
          problems.push(`Capsule claims passing non-vacuity, but passing probe '${p.source}' has no refuted broken twin.`);
        }
      }
      if (nvList.some((n) => n?.twinRefuted !== true)) {
        problems.push('Capsule claims passing non-vacuity while containing an unrefuted broken twin.');
      }
    }
  }

  // Reproduce evidence from probes + nonVacuity so hand-edited evidence arrays are caught
  if (economicProbes.length > 0) {
    try {
      const expectedEvidence = evidenceFromEconomicStress(body.probes, {
        nonVacuityResults: body.nonVacuity || [],
        requireNonVacuity: Boolean(nvClaimedOrRequired),
        forbiddenUrls,
      });
      if (canonical(expectedEvidence) !== canonical(body.evidence)) {
        problems.push('Embedded evidence items do not reproduce from probes and non-vacuity results.');
      }
    } catch (error) {
      problems.push(`Evidence reproduction failed: ${error.message}`);
    }
  }

  try {
    const concreteGuarantees = (body.policy?.guarantees || []).filter((g) => g.id !== 'economic.non-vacuity');
    if (concreteGuarantees.length === 0) {
      problems.push('Capsule policy declares zero concrete economic guarantees.');
    }
    const reproduced = releasePolicy.decide(body.policy, body.evidence);
    if (canonical(reproduced) !== canonical(body.decision)) {
      problems.push('Embedded policy decision does not reproduce from policy and evidence.');
    }
  } catch (error) {
    problems.push(`Policy re-evaluation failed: ${error.message}`);
  }

  return {
    valid: problems.length === 0,
    digest: computedDigest,
    capsuleId: `sha256:${computedDigest}`,
    verdict: body.decision?.verdict ?? null,
    problems,
  };
}

module.exports = {
  WITNESS_SCHEMA,
  EPISTEMIC_LIMITS,
  BOUNDED_MATH_NON_VACUITY_EXEMPT,
  CONSTITUTION_PATH,
  ALL_ECONOMIC_GUARANTEES,
  loadEconomicConstitution,
  startEconomicSandbox,
  withEconomicSandbox,
  compileSolidityContracts,
  deployCompiledContract,
  stressOrderingSensitivity,
  stressSandwichExposure,
  stressOracleManipulation,
  stressVaultShareInflation,
  stressLiquidationInstability,
  stressJitSequencing,
  stressFlashLoanInvariant,
  monitorPendingPrivilegedTxs,
  verifyBrokenTwinNonVacuity,
  economicDefensePolicy,
  evidenceFromEconomicStress,
  createEconomicWitnessCapsule,
  verifyEconomicWitnessCapsule,
};
