// ISLX Forge Proof-Carrying Capability Registry.
// Registers only cryptographically verified `.islxpkg` envelopes, resolves by capSpec
// (e.g. "islx/codec@1.0.0"), supports behavioral discovery by effect/keyword/domain,
// and exposes `getIrMap()` for direct linking via `packages/kernel` `linkCapabilities`.

import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  DEFAULT_FORGE_SIGNING_SECRET,
  parseEnvelope,
  serializeEnvelope,
  verifyCapabilityEnvelope,
} from './envelope.mjs';

function deepClone(v) {
  return JSON.parse(JSON.stringify(v));
}

function compareSemverDesc(a, b) {
  const pa = String(a).split('.').map((n) => Number.parseInt(n, 10) || 0);
  const pb = String(b).split('.').map((n) => Number.parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da !== db) return db - da;
  }
  return String(b).localeCompare(String(a));
}

export class CapabilityRegistry {
  constructor({ signingSecret = DEFAULT_FORGE_SIGNING_SECRET, storeDir = null } = {}) {
    this.signingSecret = signingSecret;
    this.storeDir = storeDir ? resolve(storeDir) : null;
    this._bySpec = new Map(); // capSpec ("islx/codec@1.0.0") -> envelope
    this._versionsById = new Map(); // capId ("islx/codec") -> Set<version>

    if (this.storeDir) {
      this._loadFromDisk();
    }
  }

  _specFileName(capSpec) {
    return `${String(capSpec).replace(/\//g, '__')}.islxpkg`;
  }

  _loadFromDisk() {
    if (!this.storeDir) return;
    let entries;
    try {
      entries = readdirSync(this.storeDir);
    } catch {
      return;
    }
    for (const file of entries.sort()) {
      if (!file.endsWith('.islxpkg')) continue;
      try {
        const raw = readFileSync(join(this.storeDir, file), 'utf8');
        const env = parseEnvelope(raw);
        this.register(env, { persist: false });
      } catch {
        // Ignore corrupt/unverified files on disk
      }
    }
  }

  /**
   * Registers a verified `.islxpkg` capability envelope.
   * Refuses any tampered or unverified envelope.
   */
  register(envelope, { signingSecret = this.signingSecret, persist = true } = {}) {
    if (!envelope || typeof envelope !== 'object') {
      return {
        ok: false,
        code: 'UNVERIFIED_CAPABILITY',
        errors: [{ code: 'UNVERIFIED_CAPABILITY', message: 'Cannot register null or invalid envelope' }],
      };
    }

    // Check if caller passed the wrapper result from buildCapabilityEnvelope ({ ok, envelope })
    if (envelope.ok === false && envelope.code) {
      return {
        ok: false,
        code: envelope.code,
        errors: envelope.errors || [{ code: envelope.code, message: 'Envelope build failed' }],
      };
    }
    const env = envelope.envelope && envelope.manifest === undefined ? envelope.envelope : envelope;

    const check = verifyCapabilityEnvelope(env, { signingSecret });
    if (!check.ok) {
      return {
        ok: false,
        code: check.code || 'CAPABILITY_TAMPERED',
        errors: check.errors,
      };
    }

    const stored = deepClone(env);
    const { capId, version, capSpec } = stored.manifest;
    this._bySpec.set(capSpec, stored);

    if (!this._versionsById.has(capId)) {
      this._versionsById.set(capId, new Set());
    }
    this._versionsById.get(capId).add(version);

    if (persist && this.storeDir) {
      mkdirSync(this.storeDir, { recursive: true });
      writeFileSync(join(this.storeDir, this._specFileName(capSpec)), serializeEnvelope(stored), 'utf8');
    }

    return {
      ok: true,
      code: 'REGISTERED',
      capSpec,
      capId,
      version,
      envelopeSha256: stored.envelopeSha256,
      irHash: stored.irHash,
      errors: [],
    };
  }

  /**
   * Resolves a capability by exact spec (e.g. `"islx/codec@1.0.0"`) or unversioned capId
   * (returning the highest registered semver version). Re-verifies integrity before returning.
   */
  resolve(capSpec, { verify = true, signingSecret = this.signingSecret } = {}) {
    const key = String(capSpec || '').trim();
    if (!key) return null;

    let found = this._bySpec.get(key) || null;
    if (!found && !key.includes('@') && this._versionsById.has(key)) {
      const versions = [...this._versionsById.get(key)].sort(compareSemverDesc);
      if (versions.length > 0) {
        found = this._bySpec.get(`${key}@${versions[0]}`) || null;
      }
    }

    if (!found) return null;

    if (verify) {
      const check = verifyCapabilityEnvelope(found, { signingSecret });
      if (!check.ok) {
        return null;
      }
    }

    return deepClone(found);
  }

  has(capSpec) {
    return this.resolve(capSpec, { verify: false }) !== null;
  }

  /**
   * Returns a plain `{ [capSpec]: ProgramIR }` map of all verified registered capabilities
   * suitable for passing directly into `packages/kernel` `linkCapabilities(programIr, irMap)`.
   */
  getIrMap({ signingSecret = this.signingSecret } = {}) {
    const out = {};
    for (const spec of [...this._bySpec.keys()].sort()) {
      const env = this.resolve(spec, { verify: true, signingSecret });
      if (env && env.programIr) {
        out[spec] = env.programIr;
      }
    }
    return out;
  }

  /**
   * Lists metadata summaries for all registered verified capabilities in deterministic order.
   */
  list() {
    const results = [];
    for (const spec of [...this._bySpec.keys()].sort()) {
      const env = this._bySpec.get(spec);
      results.push({
        capSpec: env.manifest.capSpec,
        capId: env.manifest.capId,
        version: env.manifest.version,
        domain: env.manifest.domain,
        description: env.manifest.description,
        keywords: [...(env.manifest.keywords || [])],
        declaredEffects: [...(env.declaredEffects || [])],
        exportedFunctions: (env.exportedFunctions || []).map((f) => ({ ...f, params: [...f.params] })),
        contractHash: env.contractHash,
        graphHash: env.graphHash,
        irHash: env.irHash,
        envelopeSha256: env.envelopeSha256,
      });
    }
    return results;
  }

  /**
   * Behavioral discovery across verified capabilities by effect, keyword, domain, or exported function name.
   */
  discover({ effect = null, keyword = null, domain = null, fnName = null } = {}) {
    const normEffect = effect ? String(effect).trim().toLowerCase() : null;
    const normKeyword = keyword ? String(keyword).trim().toLowerCase() : null;
    const normDomain = domain ? String(domain).trim().toLowerCase() : null;
    const normFn = fnName ? String(fnName).trim().toLowerCase() : null;

    const matches = [];
    for (const spec of [...this._bySpec.keys()].sort()) {
      const env = this._bySpec.get(spec);

      if (normEffect) {
        const hasEffect = (env.declaredEffects || []).some(
          (e) => e.toLowerCase() === normEffect || e.toLowerCase().includes(normEffect)
        );
        if (!hasEffect) continue;
      }

      if (normDomain) {
        const dom = String(env.manifest.domain || '').toLowerCase();
        if (dom !== normDomain && !dom.includes(normDomain)) continue;
      }

      if (normFn) {
        const hasFn = (env.exportedFunctions || []).some(
          (f) => f.name.toLowerCase() === normFn || f.name.toLowerCase().includes(normFn)
        );
        if (!hasFn) continue;
      }

      if (normKeyword) {
        const haystack = [
          env.manifest.capSpec,
          env.manifest.capId,
          env.manifest.domain,
          env.manifest.description,
          ...(env.manifest.keywords || []),
          ...(env.declaredEffects || []),
          ...(env.exportedFunctions || []).map((f) => f.name),
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(normKeyword)) continue;
      }

      matches.push({
        capSpec: env.manifest.capSpec,
        capId: env.manifest.capId,
        version: env.manifest.version,
        domain: env.manifest.domain,
        description: env.manifest.description,
        keywords: [...(env.manifest.keywords || [])],
        declaredEffects: [...(env.declaredEffects || [])],
        exportedFunctions: (env.exportedFunctions || []).map((f) => ({ ...f, params: [...f.params] })),
        contractHash: env.contractHash,
        graphHash: env.graphHash,
        irHash: env.irHash,
        envelopeSha256: env.envelopeSha256,
        envelope: deepClone(env),
      });
    }

    return matches;
  }
}
