// Signed ISL intents for exact Safe transfers and direct governance state transitions.
const { sign, verify, createPrivateKey, createPublicKey } = require('node:crypto');
const { parse } = require('../core/isl/vendor/isl-parser.cjs');
const { canonical } = require('../core/canonical-json');
const { keccak256 } = require('../core/keccak');
const { blockRef, hex, quantity } = require('../core/rpc');
const { readerFor } = require('./consensus');
const { normalize, transactionHash } = require('./multisig');
const { effectsFrom, DRIVER, HOLDER } = require('./fork');
const { bytes, read, saveNew, keyOf } = require('./constitution-io');
const { sha256 } = require('./source-binding');

const governance = require('./transaction-intent-governance');
const governanceSchema = 'guardefi.governance-intent.v1';
const signatureDomain = (body) => (body.schema === governanceSchema ? 'GuardeFi.GovernanceIntent.v1\0' : DOMAIN);
const mismatch = (error) => error instanceof EffectMismatch || error instanceof governance.GovernanceMismatch;
const SCHEMA = 'guardefi.transfer-intent.v1';
const DOMAIN = 'GuardeFi.TransferIntent.v1\0';
const ADDRESS = /^0x[0-9a-f]{40}$/;
const HASH = /^0x[0-9a-f]{64}$/;
const ID = /^[0-9a-f]{64}$/;
const ZERO = '0x' + '0'.repeat(40);
const WORD = (n) => BigInt(n).toString(16).padStart(64, '0');
const SLOT = (n, slot) => keccak256('0x' + WORD(n) + WORD(slot));
const SELECT = (sig) => keccak256(sig).slice(0, 10);
const TRANSFER_EVENT = keccak256('Transfer(address,address,uint256)');
const SUCCESS = keccak256('ExecutionSuccess(bytes32,uint256)');
const EXEC = SELECT('execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)');
const MAX = (1n << 256n) - 1n;
const PROXY = '0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c';
const SINGLETON = '0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4';
const hash = (object) => sha256(canonical(object));
const spki = (key) => key.export({ type: 'spki', format: 'der' }).toString('base64');
const uint = (s) => typeof s === 'string' && /^(?:0|[1-9][0-9]{0,77})$/.test(s) && BigInt(s) <= MAX;

function describe(tx, expect) {
  if (!expect || (!governance.supported(expect.kind) && !['native', 'erc20'].includes(expect.kind)))
    throw new Error('Supply a supported reviewed transfer or governance operation.');
  if (
    tx.type !== 'safe' ||
    tx.safe !== expect.safe ||
    tx.chainId !== expect.chainId ||
    tx.operation !== 0 ||
    tx.safeTxGas !== '0' ||
    tx.baseGas !== '0' ||
    tx.gasPrice !== '0' ||
    tx.gasToken !== ZERO ||
    tx.refundReceiver !== ZERO
  ) {
    throw new Error('Expected an exact Safe CALL without a refund.');
  }
  const isGovernance = governance.supported(expect.kind);
  if (isGovernance) governance.validate(tx, expect);
  else {
    const required = [
      'kind',
      'safe',
      'chainId',
      'asset',
      'recipient',
      'amount',
      ...(expect.kind === 'erc20' ? ['balanceMappingSlot', 'tokenRuntimeHash'] : []),
    ];
    if (canonical(Object.keys(expect).sort()) !== canonical(required.sort()))
      throw new Error('Incomplete or unsupported transfer effect fields.');
    for (const addr of [expect.safe, expect.recipient, ...(expect.kind === 'erc20' ? [expect.asset] : [])]) {
      if (!ADDRESS.test(addr) || BigInt(addr) <= 255n || [DRIVER, HOLDER].includes(addr))
        throw new Error('Use canonical nonzero, non-reserved transfer addresses.');
    }
    if (
      new Set([expect.safe, expect.recipient, expect.asset]).size !== 3 ||
      !uint(expect.amount) ||
      expect.amount === '0' ||
      !uint(expect.chainId)
    ) {
      throw new Error('Transfer needs distinct accounts and a positive base-unit amount.');
    }
    if (expect.kind === 'native') {
      if (expect.asset !== 'native' || tx.to !== expect.recipient || tx.value !== expect.amount || tx.data !== '0x')
        throw new Error('Safe calldata or value differs from native transfer intent.');
    } else {
      const calldata = SELECT('transfer(address,uint256)') + WORD(expect.recipient) + WORD(expect.amount);
      if (
        tx.to !== expect.asset ||
        tx.value !== '0' ||
        tx.data !== calldata ||
        !uint(expect.balanceMappingSlot) ||
        !HASH.test(expect.tokenRuntimeHash)
      ) {
        throw new Error('Safe calldata or token bindings differ from ERC-20 transfer intent.');
      }
    }
  }
  const fields = { ...expect, nonce: tx.nonce, safeTxHash: transactionHash(tx) };
  const declarations = Object.keys(fields)
    .sort()
    .map((k) => '    ' + k + ': String');
  const invariants = Object.keys(fields)
    .sort()
    .map((k) => '      - ' + k + ' == ' + JSON.stringify(fields[k]));
  const source = [
    isGovernance ? 'domain GovernanceIntent {' : 'domain TransferIntent {',
    '  version: "1.0.0"',
    isGovernance ? '  entity Operation {' : '  entity Payment {',
    ...declarations,
    '    invariants {',
    ...invariants,
    '    }',
    '  }',
    '}',
    '',
  ].join('\n');
  const parsed = parse(source, 'transfer-intent.isl');
  const node = parsed.domain?.entities?.[0];
  if (
    !parsed.success ||
    node?.invariants.length !== Object.keys(fields).length ||
    !node.invariants.every(
      (p, i) =>
        p.kind === 'BinaryExpr' &&
        p.operator === '==' &&
        p.left.kind === 'Identifier' &&
        p.left.name === Object.keys(fields).sort()[i] &&
        p.right.kind === 'StringLiteral' &&
        p.right.value === fields[p.left.name]
    )
  )
    throw new Error('ISL parser did not preserve transfer intent.');
  return source;
}

function validateBody(body) {
  if (
    !Number.isFinite(Date.parse(body?.validFrom)) ||
    new Date(body.validFrom).toISOString() !== body.validFrom ||
    Date.parse(body.expiresAt) <= Date.parse(body.validFrom) ||
    body?.schema !== (governance.supported(body?.effects?.kind) ? governanceSchema : SCHEMA) ||
    !ID.test(body.policyDigest) ||
    body.transactionHash !== transactionHash(normalize(body.transaction)) ||
    canonical(normalize(body.transaction)) !== canonical(body.transaction) ||
    body.isl !== describe(body.transaction, body.effects) ||
    body.islSha256 !== sha256(body.isl) ||
    !Number.isFinite(Date.parse(body.expiresAt)) ||
    new Date(body.expiresAt).toISOString() !== body.expiresAt
  ) {
    throw new Error('Malformed transfer intent or transaction binding.');
  }
}

function approved(file, expected, reviewer, policy) {
  if (!ID.test(expected) || !reviewer) throw new Error('Signed intent needs an independent digest and reviewer key.');
  return verifyApproval(read(file), expected, keyOf(reviewer), policy);
}

function verifyApproval(record, expected, key, policy) {
  validateBody(record.body);
  if (record.digest !== expected || hash(record.body) !== expected) throw new Error('Transfer intent digest mismatch.');
  if (
    record.signature?.algorithm !== 'Ed25519' ||
    record.signature.publicKey !== spki(key) ||
    !verify(
      null,
      Buffer.from(signatureDomain(record.body) + expected),
      key,
      Buffer.from(record.signature.value, 'base64')
    )
  )
    throw new Error('Transfer intent reviewer mismatch.');
  if (
    policy &&
    (hash(policy) !== record.body.policyDigest ||
      (Object.hasOwn(policy, 'intentReviewer') && policy.intentReviewer !== spki(key)))
  ) {
    throw new Error('Transfer intent policy or protected reviewer changed.');
  }
  return record;
}

function requestConfirmation(record, policy, actual) {
  if (Date.parse(record.body.expiresAt) <= Date.now() || Date.parse(record.body.validFrom) > Date.now())
    throw new Error('Transfer intent is outside its validity window.');
  if (hash(policy) !== record.body.policyDigest || transactionHash(actual) !== record.body.transactionHash)
    throw new Error('Exact transaction or policy changed after approval.');
}

async function identities(readRpc, tag, e) {
  if (quantity(await readRpc('eth_chainId')) !== BigInt(e.chainId))
    throw new Error('Intent chain differs from RPC chain.');
  const [proxy, slot] = await Promise.all([
    readRpc('eth_getCode', [e.safe, tag]),
    readRpc('eth_getStorageAt', [e.safe, '0x0', tag]),
  ]);
  if (keccak256(proxy) !== PROXY || !/^0x0{24}[0-9a-f]{40}$/i.test(slot))
    throw new Error('Unsupported Safe proxy runtime or singleton slot.');
  const singleton = '0x' + slot.slice(-40).toLowerCase();
  if (keccak256(await readRpc('eth_getCode', [singleton, tag])) !== SINGLETON)
    throw new Error('Unsupported Safe singleton runtime.');
  if (governance.supported(e.kind)) {
    await governance.directIdentity(readRpc, tag, e);
    return singleton;
  }
  const code = await readRpc('eth_getCode', [e.kind === 'native' ? e.recipient : e.asset, tag]);
  if (
    e.kind === 'native' ? code !== '0x' : !/^0x(?:[a-f0-9]{2})+$/i.test(code) || keccak256(code) !== e.tokenRuntimeHash
  ) {
    throw new Error('Recipient or asset runtime does not match approved transfer profile.');
  }
  return singleton;
}

class EffectMismatch extends Error {}

function expectedTransferLog(l, e) {
  return (
    l.address === e.asset &&
    canonical(l.topics) === canonical([TRANSFER_EVENT, '0x' + WORD(e.safe), '0x' + WORD(e.recipient)]) &&
    l.data === '0x' + WORD(e.amount)
  );
}
function fieldsMatch(call, tx) {
  return (
    call?.type === 'CALL' &&
    call.from === tx.safe &&
    call.to === tx.to &&
    call.value === tx.value &&
    call.input === tx.data &&
    !call.reverted &&
    call.calls.length === 0
  );
}

function deltaMap(list) {
  return new Map(list.map((r) => [r.address, BigInt(r.after) - BigInt(r.before)]));
}
function withDelta(map, address, value) {
  const delta = (map.get(address) || 0n) + value;
  if (delta) map.set(address, delta);
  else map.delete(address);
}
function balanceDiffMatches(effects, expected) {
  const actual = deltaMap(effects.balances);
  return actual.size === expected.size && [...expected].every(([a, d]) => actual.get(a) === d);
}

async function effectsMatch(body, effects, transfer, readRpc, tag, mined = null) {
  const e = body.effects,
    tx = body.transaction;
  const isGovernance = governance.supported(e.kind);
  if (isGovernance && transfer?.calls?.length)
    throw new Error('Nested or delegated governance calls are outside the direct profile.');
  let observation;
  if (effects.status !== 'success' || !fieldsMatch(transfer, tx) || effects.code.length)
    throw new EffectMismatch('Executed call tree does not match the approved transfer.');
  const storage = effects.storage.filter((s) => !(mined && s.address === tx.safe));
  if (mined) {
    const writes = effects.storage.find((s) => s.address === tx.safe)?.writes;
    if (
      writes?.length !== 1 ||
      writes[0].slot !== '0x' + WORD(5) ||
      BigInt(writes[0].before) !== BigInt(tx.nonce) ||
      BigInt(writes[0].after) !== BigInt(tx.nonce) + 1n
    )
      throw new EffectMismatch('Observed Safe nonce change differs from approved nonce.');
  }
  const logs = effects.logs.filter(
    (l) =>
      !(
        mined &&
        l.address === tx.safe &&
        canonical(l.topics) === canonical([SUCCESS, body.transactionHash]) &&
        BigInt(l.data) === 0n
      )
  );
  const expectedBalances = new Map();
  if (mined) {
    withDelta(expectedBalances, mined.payer, -mined.gasCost);
    withDelta(expectedBalances, mined.miner, mined.tip);
  }
  if (isGovernance) {
    observation = await governance.verifyEffects(e, { storage, logs, call: transfer, read: readRpc, tag, mined });
  } else if (e.kind === 'native') {
    const amount = BigInt(e.amount);
    withDelta(expectedBalances, e.safe, -amount);
    withDelta(expectedBalances, e.recipient, amount);
    if (storage.length || logs.length) throw new EffectMismatch('Unexpected storage or logs in native transfer.');
  } else {
    const amount = BigInt(e.amount);
    if (
      transfer.output !== '0x' + WORD(1) ||
      storage.length !== 1 ||
      storage[0].address !== e.asset ||
      storage[0].writes.length !== 2 ||
      logs.length !== 1 ||
      !expectedTransferLog(logs[0], e)
    )
      throw new EffectMismatch('Expected exactly one ERC-20 Transfer and two accounting writes.');
    const stateDiff = Object.fromEntries(storage[0].writes.map((w) => [w.slot, w.after]));
    for (const [owner, delta] of [
      [e.safe, -amount],
      [e.recipient, amount],
    ]) {
      const slot = SLOT(owner, e.balanceMappingSlot);
      const write = storage[0].writes.find((w) => w.slot === slot);
      const call = { to: e.asset, data: SELECT('balanceOf(address)') + WORD(owner) };
      const postParams = mined ? [call, mined.tag] : [call, tag, { [e.asset]: { stateDiff } }];
      const [raw, getter, post] = await Promise.all([
        readRpc('eth_getStorageAt', [e.asset, slot, tag]),
        readRpc('eth_call', [call, tag]),
        readRpc('eth_call', postParams),
      ]);
      if (!HASH.test(raw) || !HASH.test(getter) || !HASH.test(post))
        throw new Error('Invalid token balance observation.');
      if (
        !write ||
        BigInt(raw) !== BigInt(getter) ||
        BigInt(write.before) !== BigInt(raw) ||
        BigInt(post) !== BigInt(write.after) ||
        BigInt(write.after) - BigInt(write.before) !== delta
      )
        throw new EffectMismatch('Reviewed token balance slots and witnessed balances differ from approved amount.');
    }
  }
  if (!balanceDiffMatches(effects, expectedBalances)) throw new EffectMismatch('Unexpected native value movement.');
  return observation;
}

async function reviewIntent({ review, policy, args }) {
  const { opt, one, rpc } = args;
  const flags = ['intent', 'intent-digest', 'intent-key'];
  if (!Object.hasOwn(policy, 'intentReviewer') && !flags.some((k) => opt[k])) return null;
  if (!flags.every((k) => opt[k]?.length === 1))
    throw new Error('Protected review requires --intent, --intent-digest and --intent-key.');
  const record = approved(one('intent'), one('intent-digest'), one('intent-key'), policy);
  const base = {
    digest: record.digest,
    islSha256: record.body.islSha256,
    transactionHash: record.body.transactionHash,
    policyDigest: record.body.policyDigest,
    expiresAt: record.body.expiresAt,
    effects: record.body.effects,
    executionAuthorized: false,
  };
  try {
    requestConfirmation(record, policy, review.transaction);
  } catch (error) {
    return { ...base, decision: 'NO_SHIP', reason: error.message };
  }
  const sim = review.simulation;
  if (!rpc() || !review.block || !sim || sim.status === 'unresolved')
    return { ...base, decision: 'REVIEW', reason: 'Simulation or pinned chain state unavailable.' };
  try {
    const readRpc = readerFor(rpc());
    const tag = hex(BigInt(review.block.number));
    const singleton = await identities(readRpc, tag, record.body.effects);
    if (governance.supported(record.body.effects.kind)) {
      const nonce = await readRpc('eth_getStorageAt', [record.body.transaction.safe, '0x5', tag]);
      if (!HASH.test(nonce)) throw new Error('Missing canonical Safe nonce observation.');
      if (BigInt(nonce) !== BigInt(record.body.transaction.nonce))
        throw new EffectMismatch('Safe nonce differs from approved governance intent.');
    }
    if (sim.status !== 'success' || sim.violations?.length)
      return { ...base, decision: 'NO_SHIP', reason: 'Atomic execution reverted or violated transaction policy.' };
    if (sim.effects.calls.calls.length !== 1) throw new EffectMismatch('Expected exactly one simulated Safe transfer.');
    const observation = await effectsMatch(record.body, sim.effects, sim.effects.calls.calls[0], readRpc, tag);
    if (observation)
      observation.identities = {
        targetRuntimeHash: record.body.effects.targetRuntimeHash,
        safeProxyHash: PROXY,
        safeSingletonHash: SINGLETON,
        singleton,
      };
    const anchor = blockRef(await readRpc('eth_getBlockByNumber', [tag, false]), BigInt(review.block.number));
    if (
      anchor.hash !== review.block.hash ||
      quantity(await readRpc('eth_chainId')) !== BigInt(record.body.effects.chainId)
    )
      throw new Error('Block or chain changed during review.');
    return {
      ...base,
      decision: 'SHIP',
      method: sim.method,
      block: review.block,
      effectsSha256: sim.effectsSha256,
      rpcTrust: readRpc.trust,
      ...(observation ? { governanceObservation: observation } : {}),
      scope:
        'Exact signed effects simulated against the reviewed Safe state. Safe owner signatures, guards and outer execution remain separate.',
    };
  } catch (error) {
    return { ...base, decision: mismatch(error) ? 'NO_SHIP' : 'REVIEW', reason: error.message };
  }
}

// The direct owner execution form. ABI encoding, Safe gas/refund fields and
// signed inner calldata must agree byte for byte; only signature bytes vary.
function checkEnvelope(data, tx) {
  if (
    typeof data !== 'string' ||
    !data.startsWith(EXEC) ||
    !/^0x(?:[0-9a-f]{2})+$/.test(data) ||
    data.length > 2 * 1024 * 1024
  )
    throw new Error('Expected direct execTransaction calldata.');
  const inner = tx.data.slice(2);
  const padded = inner.padEnd(Math.ceil(inner.length / 64) * 64, '0');
  const fixed = [
    tx.to,
    tx.value,
    320,
    tx.operation,
    tx.safeTxGas,
    tx.baseGas,
    tx.gasPrice,
    tx.gasToken,
    tx.refundReceiver,
    352 + padded.length / 2,
  ]
    .map(WORD)
    .join('');
  const prefix = EXEC + fixed + WORD(inner.length / 2) + padded;
  if (!data.startsWith(prefix) || data.length < prefix.length + 64)
    throw new Error('Mined transaction fields differ from signed Safe envelope.');
  const tail = data.slice(prefix.length);
  const length = Number(BigInt('0x' + tail.slice(0, 64)));
  if (
    !Number.isSafeInteger(length) ||
    length < 65 ||
    tail.length !== 64 + Math.ceil(length / 32) * 64 ||
    /[^0]/.test(tail.slice(64 + length * 2))
  )
    throw new Error('Noncanonical Safe signature envelope.');
}

async function observe(record, args) {
  const { one, rpc } = args;
  const id = one('mined');
  if (!HASH.test(id) || !rpc()) throw new Error('Observe requires --mined TX_HASH and --rpc URL.');
  const readRpc = readerFor(rpc());
  const [receipt, transaction] = await Promise.all([
    readRpc('eth_getTransactionReceipt', [id]),
    readRpc('eth_getTransactionByHash', [id]),
  ]);
  const { transaction: tx, effects: e } = record.body;
  if (!receipt || !transaction) throw new Error('Mined transaction is unavailable.');
  if (
    receipt.status !== '0x1' ||
    receipt.transactionHash?.toLowerCase() !== id ||
    transaction.hash?.toLowerCase() !== id ||
    transaction.to?.toLowerCase() !== tx.safe ||
    transaction.blockHash !== receipt.blockHash ||
    quantity(transaction.value) !== 0n
  ) {
    throw new EffectMismatch('Mined transaction identity or execution status differs from approved Safe.');
  }
  checkEnvelope(transaction.input, tx);
  const block = quantity(receipt.blockNumber);
  if (block === 0n) throw new Error('Missing preceding block.');
  const tag = hex(block);
  const header = await readRpc('eth_getBlockByNumber', [tag, false]);
  if (blockRef(header, block).hash !== receipt.blockHash || !header.transactions?.includes(id))
    throw new Error('Mined transaction is not in the canonical block.');
  const timestamp = Number(quantity(header.timestamp)) * 1000;
  if (timestamp < Date.parse(record.body.validFrom) || timestamp >= Date.parse(record.body.expiresAt))
    throw new EffectMismatch('Transaction mined outside reviewed validity window.');
  const success = (l) =>
    l.address?.toLowerCase() === tx.safe &&
    canonical(l.topics) === canonical([SUCCESS, record.body.transactionHash]) &&
    l.data === '0x' + WORD(0);
  if (receipt.logs.filter(success).length !== 1)
    throw new EffectMismatch('Missing or ambiguous Safe success event for signed hash.');
  const parent = hex(block - 1n);
  const singleton = await identities(readRpc, parent, e);
  if ((await identities(readRpc, tag, e)) !== singleton)
    throw new Error('Safe implementation changed in the execution block.');
  const [diff, calls] = await Promise.all([
    readRpc('debug_traceTransaction', [id, { tracer: 'prestateTracer', tracerConfig: { diffMode: true } }]),
    readRpc('debug_traceTransaction', [id, { tracer: 'callTracer', tracerConfig: { withLog: true } }]),
  ]);
  if (!diff?.pre || !diff?.post || !calls) throw new Error('Missing complete transaction trace.');
  const observed = effectsFrom({ diff, calls });
  const root = observed.calls,
    delegate = root.calls[0];
  if (
    root.from !== transaction.from.toLowerCase() ||
    root.to !== tx.safe ||
    root.input !== transaction.input ||
    root.calls.length !== 1 ||
    delegate.type !== 'DELEGATECALL' ||
    delegate.to !== singleton ||
    delegate.reverted ||
    delegate.input !== transaction.input
  )
    throw new EffectMismatch('Unexpected Safe execution path.');
  const callsToCheck = delegate.calls.filter(
    (c) =>
      !(
        c.type === 'STATICCALL' &&
        c.to === '0x' + '0'.repeat(39) + '1' &&
        c.value === '0' &&
        !c.reverted &&
        !c.calls.length
      )
  );
  if (callsToCheck.length !== 1 || observed.logs.filter(success).length !== 1)
    throw new EffectMismatch('Safe performed additional calls or missing success log.');
  const used = quantity(receipt.gasUsed),
    price = quantity(receipt.effectiveGasPrice),
    baseFee = quantity(header.baseFeePerGas);
  if (price < baseFee || !ADDRESS.test(header.miner?.toLowerCase())) throw new Error('Invalid gas accounting.');
  const observation = await effectsMatch(record.body, observed, callsToCheck[0], readRpc, parent, {
    tag,
    payer: root.from,
    miner: header.miner.toLowerCase(),
    gasCost: used * price,
    tip: used * (price - baseFee),
  });
  if (observation)
    observation.identities = {
      targetRuntimeHash: e.targetRuntimeHash,
      safeProxyHash: PROXY,
      safeSingletonHash: SINGLETON,
      singleton,
    };
  const final = blockRef(await readRpc('eth_getBlockByNumber', [tag, false]), block);
  if (final.hash !== receipt.blockHash || quantity(await readRpc('eth_chainId')) !== BigInt(tx.chainId))
    throw new Error('Observed chain or block changed.');
  return {
    status: 'MATCHED',
    ...(observation ? { governanceObservation: observation } : {}),
    assurance: 'runtime-observed',
    digest: record.digest,
    safeTxHash: record.body.transactionHash,
    transactionHash: id,
    block: block.toString(),
    blockHash: final.hash,
    effectsSha256: hash(observed),
    rpcTrust: readRpc.trust,
    executionAuthorized: false,
  };
}

function feeBinding(effects, digest, reviewer) {
  return {
    signature: 'setFee(uint256)',
    approvalDigest: digest,
    reviewer,
    target: effects.target,
    targetRuntimeHash: effects.targetRuntimeHash,
    feeBps: effects.after,
  };
}

// The generic decoder leaves setFee ambiguous. Interpret this scalar only after the independently
// pinned intent, direct target runtime, exact storage effect and event have all been checked.
async function reviewForSigning({ tx, options, args }) {
  const review = await require('./multisig').reviewTransaction(tx, options);
  const intentGate = await reviewIntent({ review, policy: options.policy, args });
  const e = intentGate?.effects;
  if (e?.kind !== 'set-fee' || intentGate.decision !== 'SHIP' || !options.policy.intentReviewer)
    return { review, intentGate };
  const call = review.calls;
  const decoded = review.evidence.filter((item) => item.source === 'tx:decoded');
  if (!call.error || call.calls.length || decoded.length !== 1 || decoded[0].status !== 'unknown')
    return { review, intentGate };
  governance.validate(review.transaction, e);
  const approval = approved(args.one('intent'), intentGate.digest, args.one('intent-key'), options.policy);
  const binding = {
    ...feeBinding(e, intentGate.digest, options.policy.intentReviewer),
    approval,
    policy: options.policy,
  };
  const detail =
    'Decoded ' +
    binding.signature +
    ' on the policy-pinned target after verifying signed fee intent ' +
    binding.approvalDigest +
    '.';
  const evidence = review.evidence.map((item) =>
    item === decoded[0] ? { ...item, status: 'pass', assurance: 'static', detail } : item
  );
  const undecoded = call.to + ' ' + call.selector + ': ' + call.error;
  const findings = review.findings.filter((f) => !(f.title === 'Call not decoded' && f.detail === undecoded));
  return {
    review: {
      ...review,
      evidence,
      findings,
      calls: { ...call, error: null, function: binding.signature, kind: 'parameter', args: { feeBps: e.after } },
      intent: [
        'Call ' + binding.signature + ' on ' + e.target + ' to change feeBps from ' + e.before + ' to ' + e.after + '.',
      ],
    },
    intentGate: { ...intentGate, decoderBinding: binding },
  };
}

function assertGovernanceWitness(receipt, record) {
  const gate = receipt.engineGate.intentGate;
  if (gate.decision === 'SHIP' && governance.supported(record.body.effects.kind)) {
    const simulations = receipt.witnesses.filter((w) => w?.simulation).map((w) => w.simulation);
    const [sim] = simulations;
    if (
      simulations.length !== 1 ||
      sim?.status !== 'success' ||
      sim.violations?.length ||
      sim.effects?.status !== 'success' ||
      hash(sim.effects) !== gate.effectsSha256 ||
      sim.effectsSha256 !== gate.effectsSha256 ||
      canonical(sim.block) !== canonical(gate.block) ||
      canonical(gate.block) !== canonical(receipt.subject.block) ||
      sim.effects.code.length ||
      sim.effects.balances.length ||
      sim.effects.calls.calls.length !== 1 ||
      !fieldsMatch(sim.effects.calls.calls[0], record.body.transaction)
    ) {
      throw new Error('Signed governance receipt does not carry the bound successful simulation.');
    }
    const identity = gate.governanceObservation?.identities;
    if (
      identity?.targetRuntimeHash !== record.body.effects.targetRuntimeHash ||
      identity.safeProxyHash !== PROXY ||
      identity.safeSingletonHash !== SINGLETON ||
      !ADDRESS.test(identity.singleton) ||
      identity.singleton === ZERO
    ) {
      throw new Error('Governance observation lacks the approved contract runtime identities.');
    }
    const write = governance.traceWrite(
      record.body.effects,
      sim.effects.storage,
      sim.effects.logs,
      sim.effects.calls.calls[0]
    );
    governance.checkObserved(record.body.effects, gate.governanceObservation, write);
  }
}

// Portable receipts carry the source signature and policy needed to check the sole optional decoder.
// The relying party can separately pin this approval, reviewer, transaction and policy.
function assertRecordedFeeDecoder(receipt) {
  const gate = receipt.engineGate?.intentGate;
  const entry = gate?.decoderBinding;
  const tx = receipt.subject?.transaction;
  const isFee = typeof tx?.data === 'string' && tx.data.startsWith(SELECT('setFee(uint256)'));
  const evidence = receipt.guarantees.flatMap((g) => g.evidence).concat(receipt.unclaimedEvidence || []);
  const decoded = evidence.filter((item) => item.source === 'tx:decoded');
  const passed = decoded.some((item) => item.status === 'pass');
  if (!entry && (!isFee || !passed)) return true;
  if (!entry || !isFee || !passed || gate.decision !== 'SHIP')
    throw new Error('Fee decoder lacks an exact signed approval and successful simulation.');
  const { approval, policy, ...binding } = entry;
  const reviewer = policy?.intentReviewer;
  if (
    typeof reviewer !== 'string' ||
    !/^[A-Za-z0-9+/]{59}=$/.test(reviewer) ||
    hash(policy) !== receipt.subject.transactionPolicySha256
  ) {
    throw new Error('Invalid governance fee decoder policy or reviewer.');
  }
  const key = createPublicKey({ format: 'der', type: 'spki', key: Buffer.from(reviewer, 'base64') });
  if (key.asymmetricKeyType !== 'ed25519' || spki(key) !== reviewer) throw new Error('Invalid fee reviewer identity.');
  const record = verifyApproval(approval, gate.digest, key, policy);
  if (
    record.body.effects.kind !== 'set-fee' ||
    canonical(binding) !== canonical(feeBinding(record.body.effects, record.digest, reviewer)) ||
    gate.digest !== receipt.subject.intentApprovalDigest ||
    canonical(record.body.transaction) !== canonical(normalize(tx)) ||
    record.body.transactionHash !== receipt.subject.transactionHash ||
    gate.transactionHash !== record.body.transactionHash ||
    gate.policyDigest !== record.body.policyDigest ||
    gate.islSha256 !== record.body.islSha256 ||
    canonical(gate.effects) !== canonical(record.body.effects) ||
    gate.expiresAt !== record.body.expiresAt ||
    Date.now() < Date.parse(record.body.validFrom) ||
    Date.now() >= Date.parse(record.body.expiresAt)
  ) {
    throw new Error('Receipt fee decoder differs from the signed, valid governance approval.');
  }
  assertGovernanceWitness(receipt, record);
  return true;
}

function assertIntentBinding(receipt, args) {
  const record = approved(
    args.one('intent'),
    args.one('intent-digest'),
    args.one('intent-key'),
    args.opt.policy ? read(args.one('policy')) : null
  );
  const gate = receipt.engineGate?.intentGate;
  if (
    receipt.kind !== 'transaction' ||
    receipt.subject?.intentApprovalDigest !== record.digest ||
    receipt.subject?.transactionHash !== record.body.transactionHash ||
    receipt.subject?.transactionPolicySha256 !== record.body.policyDigest ||
    gate?.digest !== record.digest ||
    canonical(gate.effects) !== canonical(record.body.effects) ||
    gate.policyDigest !== record.body.policyDigest ||
    gate.transactionHash !== record.body.transactionHash ||
    gate.islSha256 !== record.body.islSha256 ||
    gate.expiresAt !== record.body.expiresAt ||
    Date.parse(record.body.expiresAt) <= Date.now()
  )
    throw new Error('Receipt intent is stale or does not match approval.');
  assertGovernanceWitness(receipt, record);
  assertRecordedFeeDecoder(receipt);
  return true;
}

async function intentCommand(args) {
  const { pos, opt, one } = args;
  const allowed = {
    draft: ['expect', 'policy', 'expires', 'out'],
    approve: ['expected', 'sign', 'out'],
    observe: ['intent-digest', 'intent-key', 'policy', 'rpc', 'quorum', 'mined'],
  }[pos[0]];
  if (
    pos.length !== 2 ||
    !Array.isArray(allowed) ||
    Object.entries(opt).some(([k, v]) => (!allowed.includes(k) && k !== 'json') || (k !== 'rpc' && v.length !== 1))
  )
    throw new Error('Invalid intent command or options.');
  if (pos[0] === 'draft') {
    if (!one('expect') || !one('policy') || !one('expires'))
      throw new Error('Supply --expect, --policy and --expires.');
    const transaction = normalize(read(pos[1])),
      effects = read(one('expect'));
    const isl = describe(transaction, effects);
    const body = {
      schema: governance.supported(effects.kind) ? governanceSchema : SCHEMA,
      transaction,
      transactionHash: transactionHash(transaction),
      effects,
      isl,
      islSha256: sha256(isl),
      policyDigest: hash(read(one('policy'))),
      validFrom: new Date(Math.floor(Date.now() / 1000) * 1000).toISOString(),
      expiresAt: one('expires'),
    };
    validateBody(body);
    if (Date.parse(body.expiresAt) <= Date.now()) throw new Error('Choose a future expiration.');
    const draft = { body, digest: hash(body), status: 'draft', executionAuthorized: false };
    if (one('out')) saveNew(one('out'), draft);
    return { report: draft, exitCode: 0 };
  }
  if (pos[0] === 'approve') {
    const draft = read(pos[1]);
    validateBody(draft.body);
    if (
      draft.status !== 'draft' ||
      draft.digest !== hash(draft.body) ||
      one('expected') !== draft.digest ||
      Date.parse(draft.body.expiresAt) <= Date.now()
    )
      throw new Error('Invalid, stale or different reviewed intent draft.');
    if (!one('out') || !one('sign')) throw new Error('Approval requires --sign and --out.');
    const key = createPrivateKey(bytes(one('sign'), 16384));
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('Use an Ed25519 intent approval key.');
    const record = {
      body: draft.body,
      digest: draft.digest,
      signature: {
        algorithm: 'Ed25519',
        publicKey: spki(createPublicKey(key)),
        value: sign(null, Buffer.from(signatureDomain(draft.body) + draft.digest), key).toString('base64'),
      },
    };
    saveNew(one('out'), record);
    return {
      report: {
        digest: draft.digest,
        transactionHash: draft.body.transactionHash,
        file: one('out'),
        executionAuthorized: false,
      },
      exitCode: 0,
    };
  }
  if (!one('policy')) throw new Error('Provide the reviewed --policy.');
  const record = approved(pos[1], one('intent-digest'), one('intent-key'), read(one('policy')));
  try {
    return { report: await observe(record, args), exitCode: 0 };
  } catch (error) {
    const incompatible = mismatch(error);
    return {
      report: { status: incompatible ? 'MISMATCH' : 'UNKNOWN', reason: error.message, executionAuthorized: false },
      exitCode: incompatible ? 1 : 3,
    };
  }
}

module.exports = { assertRecordedFeeDecoder, reviewForSigning, intentCommand, reviewIntent, assertIntentBinding };
