// Protocol Dependency Intelligence (P1).
// Monitors external contracts, oracles, bridges, beacons, and administrative
// authorities at a block-pinned snapshot so operators know immediately when a
// change outside their own repository invalidates verified assumptions.
const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { HASH, quantity, hex, rpcReader, blockRef } = require('./rpc');
const { cast, isAddress } = require('./tools');

const SCHEMA_MANIFEST = 'guardefi.dependency-manifest.v1';
const SCHEMA_REPORT = 'guardefi.dependency-intelligence.v1';
const IMPLEMENTATION_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const BEACON_SLOT = '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';
const ROLES = new Set(['oracle', 'bridge', 'beacon', 'admin', 'external-contract']);
const OPS = new Set(['==', '!=', '<', '<=', '>', '>=']);

function digestOf(value) {
  return createHash('sha256').update(canonical(value), 'utf8').digest('hex');
}

function parseDependencyManifest(raw) {
  const input = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (!input || input.schema !== SCHEMA_MANIFEST) {
    throw new Error(`Expected schema ${SCHEMA_MANIFEST}.`);
  }
  if (typeof input.protocol !== 'string' || !input.protocol.trim()) {
    throw new Error('Dependency manifest requires a protocol name.');
  }
  if (!/^[1-9][0-9]*$/.test(String(input.chainId || ''))) {
    throw new Error('Dependency manifest requires a positive chainId.');
  }
  if (!Array.isArray(input.dependencies) || input.dependencies.length === 0 || input.dependencies.length > 64) {
    throw new Error('Dependency manifest must declare 1 to 64 external dependencies.');
  }

  const seen = new Set();
  const dependencies = input.dependencies.map((dep) => {
    const id = String(dep?.id || '').trim();
    const role = String(dep?.role || 'external-contract');
    if (!id || seen.has(id) || !ROLES.has(role) || !isAddress(dep?.address)) {
      throw new Error(`Invalid dependency entry: ${id || 'unnamed'}`);
    }
    seen.add(id);
    const assumptions = dep.assumptions || {};
    if (assumptions.expectedCodehash && !HASH.test(assumptions.expectedCodehash)) {
      throw new Error(`Invalid expectedCodehash on ${id}.`);
    }
    if (assumptions.expectedImplementation && !isAddress(assumptions.expectedImplementation)) {
      throw new Error(`Invalid expectedImplementation on ${id}.`);
    }
    const getters = Array.isArray(assumptions.getters) ? assumptions.getters.map((g) => {
      if (!/^0x[0-9a-f]{8}$/i.test(g?.selector || '') || !OPS.has(g?.op) || g?.expected === undefined) {
        throw new Error(`Invalid getter assumption on ${id}.`);
      }
      return {
        label: String(g.label || g.selector),
        selector: g.selector.toLowerCase(),
        op: g.op,
        expected: String(g.expected),
      };
    }) : [];

    return {
      id,
      role,
      address: dep.address.toLowerCase(),
      assumptions: {
        expectedCodehash: assumptions.expectedCodehash ? assumptions.expectedCodehash.toLowerCase() : null,
        expectedImplementation: assumptions.expectedImplementation ? assumptions.expectedImplementation.toLowerCase() : null,
        requireNonEmptyCode: assumptions.requireNonEmptyCode !== false,
        getters,
      },
    };
  });

  return {
    schema: SCHEMA_MANIFEST,
    protocol: input.protocol.trim(),
    chainId: String(input.chainId),
    dependencies,
  };
}

function compareScalar(observedWordHex, op, expectedStr) {
  if (typeof observedWordHex !== 'string' || !HASH.test(observedWordHex)) return null;
  const left = BigInt(observedWordHex);
  const right = expectedStr.startsWith('0x') ? BigInt(expectedStr) : BigInt(expectedStr);
  switch (op) {
    case '==': return left === right;
    case '!=': return left !== right;
    case '<': return left < right;
    case '<=': return left <= right;
    case '>': return left > right;
    case '>=': return left >= right;
    default: return false;
  }
}

/**
 * Pure deterministic evaluator over block-pinned dependency observations.
 */
function evaluateDependencyObservations(rawManifest, observationSnapshot) {
  const manifest = parseDependencyManifest(rawManifest);
  if (String(observationSnapshot?.chainId) !== manifest.chainId) {
    throw new Error(`Chain mismatch: manifest expects chain ${manifest.chainId}, observed ${observationSnapshot?.chainId}.`);
  }
  const byId = new Map((observationSnapshot.records || []).map((r) => [r.id, r]));

  const results = manifest.dependencies.map((dep) => {
    const obs = byId.get(dep.id);
    if (!obs || obs.error) {
      return {
        id: dep.id,
        role: dep.role,
        address: dep.address,
        status: 'OBSERVATION_UNAVAILABLE',
        epistemicClass: 'UNKNOWN',
        drifts: [obs?.error || 'No RPC observation recorded for dependency.'],
      };
    }

    const drifts = [];
    const { assumptions } = dep;
    if (assumptions.requireNonEmptyCode && (!obs.codePresent || !obs.codehash)) {
      drifts.push(`External dependency ${dep.address} has no runtime code (empty or self-destructed).`);
    }
    if (assumptions.expectedCodehash && obs.codehash && obs.codehash.toLowerCase() !== assumptions.expectedCodehash) {
      drifts.push(`Runtime codehash changed from ${assumptions.expectedCodehash} to ${obs.codehash.toLowerCase()}.`);
    }
    if (assumptions.expectedImplementation) {
      const actualImpl = obs.implementation ? obs.implementation.toLowerCase() : null;
      if (actualImpl !== assumptions.expectedImplementation) {
        drifts.push(`External proxy/beacon implementation drifted: expected ${assumptions.expectedImplementation}, observed ${actualImpl || 'none'}.`);
      }
    }
    for (const g of assumptions.getters) {
      const word = obs.getterWords?.[g.selector];
      const ok = compareScalar(word, g.op, g.expected);
      if (ok === null) {
        drifts.push(`Getter ${g.label} (${g.selector}) returned invalid or empty ABI word.`);
      } else if (!ok) {
        drifts.push(`External assumption ${g.label} (${g.op} ${g.expected}) violated; observed ${BigInt(word).toString()}.`);
      }
    }

    return {
      id: dep.id,
      role: dep.role,
      address: dep.address,
      observedCodehash: obs.codehash || null,
      observedImplementation: obs.implementation || null,
      status: drifts.length === 0 ? 'ASSUMPTIONS_HOLD' : 'ASSUMPTION_INVALIDATED',
      epistemicClass: 'OBSERVED',
      drifts,
    };
  });

  const invalidatedCount = results.filter((r) => r.status === 'ASSUMPTION_INVALIDATED').length;
  const unavailableCount = results.filter((r) => r.status === 'OBSERVATION_UNAVAILABLE').length;
  const overallStatus = invalidatedCount > 0
    ? 'ASSUMPTION_INVALIDATED'
    : unavailableCount > 0
      ? 'INCOMPLETE_OBSERVATION'
      : 'ASSUMPTIONS_HOLD';

  const body = {
    schema: SCHEMA_REPORT,
    protocol: manifest.protocol,
    chainId: manifest.chainId,
    block: Number(observationSnapshot.block),
    blockHash: observationSnapshot.blockHash.toLowerCase(),
    overallStatus,
    summary: {
      total: results.length,
      holding: results.filter((r) => r.status === 'ASSUMPTIONS_HOLD').length,
      invalidated: invalidatedCount,
      unavailable: unavailableCount,
    },
    dependencies: results,
  };

  return {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: digestOf(body) },
  };
}

function wordToAddress(word) {
  if (typeof word !== 'string' || !/^0x0{24}[0-9a-f]{40}$/i.test(word)) return null;
  const hexAddr = word.slice(26).toLowerCase();
  return /^0+$/.test(hexAddr) ? null : '0x' + hexAddr;
}

/**
 * Live block-pinned RPC check across all declared protocol dependencies.
 * Re-verifies blockHash at completion to reject mid-read chain reorganizations.
 */
async function checkProtocolDependencies({ manifest: rawManifest, rpcUrl, atBlock = null }) {
  const manifest = parseDependencyManifest(rawManifest);
  const read = rpcReader(rpcUrl);
  const [chainHex, latestBlock] = await Promise.all([
    read('eth_chainId'),
    read('eth_getBlockByNumber', ['latest', false]),
  ]);
  const chainId = quantity(chainHex).toString();
  const head = blockRef(latestBlock);
  const targetNum = atBlock !== null && atBlock !== undefined ? BigInt(atBlock) : head.number;
  const anchor = targetNum === head.number
    ? head
    : blockRef(await read('eth_getBlockByNumber', [hex(targetNum), false]), targetNum);
  const blockTag = hex(anchor.number);

  const records = await Promise.all(manifest.dependencies.map(async (dep) => {
    try {
      const code = await read('eth_getCode', [dep.address, blockTag]);
      const codePresent = typeof code === 'string' && code !== '0x' && code.length > 2;
      const codehash = codePresent ? (await cast(['keccak'], { input: code.toLowerCase() + '\n', timeout: 10_000 })).toLowerCase() : null;

      let implementation = null;
      if (dep.role === 'beacon') {
        const res = await read('eth_call', [{ to: dep.address, data: '0x5c60da1b' }, blockTag]).catch(() => null);
        implementation = wordToAddress(res);
      } else if (dep.assumptions.expectedImplementation) {
        const implSlot = wordToAddress(await read('eth_getStorageAt', [dep.address, IMPLEMENTATION_SLOT, blockTag]).catch(() => null));
        if (implSlot) {
          implementation = implSlot;
        } else {
          const beaconAddr = wordToAddress(await read('eth_getStorageAt', [dep.address, BEACON_SLOT, blockTag]).catch(() => null));
          if (beaconAddr) {
            const res = await read('eth_call', [{ from: dep.address, to: beaconAddr, data: '0x5c60da1b' }, blockTag]).catch(() => null);
            implementation = wordToAddress(res);
          }
        }
      }

      const getterWords = {};
      for (const g of dep.assumptions.getters) {
        const word = await read('eth_call', [{ to: dep.address, data: g.selector }, blockTag]).catch(() => null);
        getterWords[g.selector] = word;
      }

      return { id: dep.id, codePresent, codehash, implementation, getterWords };
    } catch (error) {
      return { id: dep.id, error: error.message };
    }
  }));

  const recheck = blockRef(await read('eth_getBlockByNumber', [blockTag, false]), anchor.number);
  if (recheck.hash !== anchor.hash) {
    throw new Error('Chain reorganized during dependency snapshot read; retry observation.');
  }

  return evaluateDependencyObservations(manifest, {
    chainId,
    block: Number(anchor.number),
    blockHash: anchor.hash,
    records,
  });
}

module.exports = {
  SCHEMA_MANIFEST,
  SCHEMA_REPORT,
  parseDependencyManifest,
  evaluateDependencyObservations,
  checkProtocolDependencies,
};
