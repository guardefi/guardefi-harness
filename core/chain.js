// Certificates: signing them with a keystore account and checking them
// against a deployed GatedProxy.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { cast, isAddress, isName, isRpcUrl } = require('./tools');
const { prove, specHash, contractByCodehash } = require('./prove');
const { hasBoundEvidence } = require('./evidence');
const { inspectProofCertificate } = require('./engine/proof-certificate');
const ZERO_HASH = '0x' + '0'.repeat(64);

const keystoreDir = () => process.env.GUARDEFI_KEYSTORE_DIR || path.join(os.homedir(), '.foundry', 'keystores');
const certPath = (dir, contract) => path.join(dir, 'certs', `${contract}.cert.json`);

function listAccounts() {
  const dir = keystoreDir();
  return fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => !f.startsWith('.')).sort() : [];
}

function check(rpcUrl, proxy) {
  if (!isRpcUrl(rpcUrl)) throw new Error('RPC URL must start with http:// or https://');
  if (!isAddress(proxy)) throw new Error('proxy must be a 0x address');
}

const call = (rpcUrl, to, sig, ...args) => cast(['call', to, sig, ...args, '--rpc-url', rpcUrl]);

/** Signatures as the bytes[] literal the proxy expects, ordered by signer. */
const sigList = (cert) => '[' + cert.signatures.map((s) => s.signature).join(',') + ']';

/**
 * Sign the upgrade certificate for a contract. Refuses unless the contract is
 * proven right now, against the live implementation when this project has it,
 * and the proxy on chain is bound to this project's spec.
 * The password is handed to cast through a private temp file, never argv.
 */
async function sign({ dir, contract, rpcUrl, proxy, account, password }) {
  check(rpcUrl, proxy);
  if (!isName(contract)) throw new Error('bad contract name');
  if (!listAccounts().includes(account)) throw new Error('unknown keystore account');

  // Compare with what the proxy runs now, when that code is in this project.
  const live = await call(rpcUrl, proxy, 'implementation()(address)');
  let baseline = await contractByCodehash(dir, await cast(['codehash', live, '--rpc-url', rpcUrl]));
  if (baseline === contract) baseline = null; // already live: nothing to compare with
  const result = await prove(dir, contract, baseline || undefined);
  if (result.verdict !== 'SHIP') throw new Error(`refusing to sign: ${contract} is ${result.verdict} (${result.reasons.join('; ')})`);

  const onChainSpec = await call(rpcUrl, proxy, 'specHash()(bytes32)');
  if (onChainSpec.toLowerCase() !== result.specHash.toLowerCase()) {
    throw new Error('refusing to sign: the proxy is bound to a different spec than this project');
  }
  const chainId = await cast(['chain-id', '--rpc-url', rpcUrl]);
  // With a PCU proof certificate the gate binds its digest; a spec-bounded release binds no policy hash (pre-PCU behavior).
  const policyHash = result.certificate ? '0x' + result.certificate.digest : ZERO_HASH;
  const initCall = '0x';
  const baselineCodehash = await cast(['codehash', live, '--rpc-url', rpcUrl]);
  if (baselineCodehash !== result.baselineCodehash) throw new Error('refusing to sign: proof baseline differs from live implementation');
  const nonce = await call(rpcUrl, proxy, 'nonce()(uint256)');
  const policyVersion = await call(rpcUrl, proxy, 'POLICY_VERSION()(uint256)');
  const digest = await call(rpcUrl, proxy, 'certDigest(bytes32,bytes32,bytes)(bytes32)', result.codehash, policyHash, initCall);
  // Recompute locally so a lying RPC cannot choose what gets signed.
  const local = await certificateDigest({ policyVersion, chainId, proxy, specHash: result.specHash,
    baselineCodehash, codehash: result.codehash, policyHash, initCall, nonce });
  if (local.toLowerCase() !== digest.toLowerCase()) throw new Error('refusing to sign: certificate digest mismatch between chain and local');

  const fresh = { contract, chainId, proxy, specHash: result.specHash, baselineCodehash, codehash: result.codehash, policyHash, initCall, nonce, digest: local, proofCertificate: result.certificate };
  return writeCertificate({ dir, account, password, fresh });
}

async function certificateDigest({ policyVersion, chainId, proxy, specHash, baselineCodehash, codehash, policyHash, initCall, nonce }) {
  return cast([
    'keccak',
    await cast([
      'abi-encode',
      'f(bytes32,uint256,uint256,address,bytes32,bytes32,bytes32,bytes32,bytes32,uint256)',
      await cast(['keccak', 'ShipGate.UpgradeCert.v2']),
      policyVersion,
      chainId,
      proxy,
      specHash,
      baselineCodehash,
      codehash,
      policyHash,
      await cast(['keccak', initCall]),
      nonce,
    ]),
  ]);
}

async function checkProofSubject(proof, fresh) {
  const expected = fresh.evidence ? fresh.evidence.run.proofCertificate?.digest : fresh.policyHash?.slice(2);
  if (!expected) throw new Error('A bound deployment proof is required before signing.');
  const { subject } = inspectProofCertificate(proof, expected);
  const [baselineCodehash, codehash] = await Promise.all([
    cast(['keccak', subject.baseline.bytecode]),
    cast(['keccak', subject.candidate.bytecode]),
  ]);
  if (subject.environment.chainId !== fresh.chainId || subject.environment.proxy !== fresh.proxy.toLowerCase() ||
      subject.initCalldata !== fresh.initCall || baselineCodehash !== fresh.baselineCodehash || codehash !== fresh.codehash) {
    throw new Error('Proof subject differs from the proposed deployment.');
  }
}

async function writeCertificate({ dir, account, password, fresh, allowedSigners }) {
  const proof = fresh.proofCertificate;
  // A PCU proof certificate, when present, must match the proposed deployment exactly.
  if (proof) await checkProofSubject(proof, fresh);
  // Without one (engine 2.2 spec-bounded release): the Firewall path signs its reviewed evidence commitment
  // (checked by attestProposal); the CLI path binds no policy hash, as before proof certificates existed.
  else if (!fresh.evidence && fresh.policyHash !== ZERO_HASH) throw new Error('A bound deployment proof is required for this policy hash.');
  if (!listAccounts().includes(account)) throw new Error('unknown keystore account');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-'));
  const pwFile = path.join(tmp, 'pw');
  let signature, signer;
  try {
    fs.writeFileSync(pwFile, password, { mode: 0o600 });
    const ks = ['--keystore', path.join(keystoreDir(), account), '--password-file', pwFile];
    signer = await cast(['wallet', 'address', ...ks]);
    if (!allowedSigners || allowedSigners.includes(signer.toLowerCase())) {
      signature = await cast(['wallet', 'sign', '--no-hash', fresh.digest, ...ks]);
    }
  } catch (e) {
    throw new Error('could not sign: wrong password or unreadable keystore');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  if (!signature) throw new Error('This keystore is not an attester on the reviewed proxy.');

  const file = fresh.evidence
    ? certPath(dir, `${fresh.contract}.firewall-${fresh.digest.slice(2)}`)
    : certPath(dir, fresh.contract);
  let cert = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null;
  if (!cert || cert.digest !== fresh.digest) cert = { ...fresh, signatures: [] };
  else if (fresh.evidence) cert = { ...fresh, signatures: cert.signatures };
  cert.signatures = cert.signatures.filter((s) => s.signer.toLowerCase() !== signer.toLowerCase());
  cert.signatures.push({ signer, signature });
  cert.signatures.sort((a, b) => (a.signer.toLowerCase() < b.signer.toLowerCase() ? -1 : 1));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temporary = file + '.' + randomUUID() + '.tmp';
  try {
    fs.writeFileSync(temporary, JSON.stringify(cert, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
    fs.renameSync(temporary, file);
  } finally {
    fs.rmSync(temporary, { force: true });
  }
  return { file: path.relative(dir, file), signer, signatures: cert.signatures.length };
}

/** What the chain says about a proxy, and how each saved certificate stands. */
async function status({ dir, rpcUrl, proxy }) {
  check(rpcUrl, proxy);
  const chainId = await cast(['chain-id', '--rpc-url', rpcUrl]);
  const implementation = await call(rpcUrl, proxy, 'implementation()(address)');
  const liveCodehash = await cast(['codehash', implementation, '--rpc-url', rpcUrl]);
  const onChainSpec = await call(rpcUrl, proxy, 'specHash()(bytes32)');
  const threshold = Number(await call(rpcUrl, proxy, 'THRESHOLD()(uint256)'));
  const attesters = [];
  for (const i of [0, 1, 2]) attesters.push(await call(rpcUrl, proxy, `attester${i}()(address)`));
  const localSpec = await specHash(dir);

  const certs = [];
  const certDir = path.join(dir, 'certs');
  for (const f of fs.existsSync(certDir) ? fs.readdirSync(certDir).filter((x) => x.endsWith('.cert.json')).sort() : []) {
    const cert = JSON.parse(fs.readFileSync(path.join(certDir, f), 'utf8'));
    let valid = 0;
    let note = '';
    if ((cert.evidence || f.includes('.firewall-')) && !hasBoundEvidence(cert)) {
      note = 'release evidence does not match certificate';
    } else if (cert.chainId !== chainId || cert.proxy?.toLowerCase() !== proxy.toLowerCase()) {
      note = 'for another chain or proxy';
    } else if (cert.digest?.toLowerCase() !== (await call(rpcUrl, proxy, 'certDigest(bytes32,bytes32,bytes)(bytes32)', cert.codehash, cert.policyHash || ZERO_HASH, cert.initCall || '0x')).toLowerCase()) {
      note = 'stale baseline or nonce';
    } else {
      // The chain itself counts the valid attester signatures.
      try {
        valid = Number(await call(rpcUrl, proxy, 'validProofs(bytes32,bytes32,bytes,bytes[])(uint256)', cert.codehash, cert.policyHash || ZERO_HASH, cert.initCall || '0x', sigList(cert)));
      } catch {
        note = 'rejected by the proxy';
      }
    }
    certs.push({
      contract: cert.contract,
      codehash: cert.codehash,
      valid,
      threshold,
      note,
      live: cert.codehash?.toLowerCase() === liveCodehash.toLowerCase(),
      ready: valid >= threshold,
    });
  }

  return {
    chainId,
    implementation,
    liveCodehash,
    specMatches: onChainSpec.toLowerCase() === localSpec.toLowerCase(),
    onChainSpec,
    threshold,
    attesters,
    certs,
    liveCovered: certs.some((c) => c.live && c.ready),
  };
}

module.exports = { listAccounts, sign, status, writeCertificate, certificateDigest };
