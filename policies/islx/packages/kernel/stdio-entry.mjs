#!/usr/bin/env node
// Standalone `islx-stdio/v1` runner for the ISLX Reference Kernel.
// Usage: node packages/kernel/stdio-entry.mjs <file.islx | --ir file.json>
// Supports full re-entrant call dispatch while awaiting `effect_result` frames.

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compileExecutableIslx, linkCapabilities } from './index.mjs';
import { createKernelInstance } from './interpreter.mjs';
import { INTRINSICS, IslxBytes } from './intrinsics.mjs';

function serializeJson(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : 'null';
  if (typeof value === 'bigint') return value.toString(10);
  if (typeof value === 'string') return JSON.stringify(value);
  if (value instanceof IslxBytes) return JSON.stringify(INTRINSICS.bytes_to_b64(value));
  if (Array.isArray(value)) {
    return `[${value.map(serializeJson).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value);
    const parts = [];
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      const v = value[k];
      if (v === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${serializeJson(v)}`);
    }
    return `{${parts.join(',')}}`;
  }
  return 'null';
}

function writeFrame(obj) {
  process.stdout.write(`${serializeJson(obj)}\n`);
}

function loadProgramIrFromArgs(argv) {
  let irMode = false;
  let filePath = null;
  let maxSteps = 5_000_000;
  const capSpecs = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--ir') {
      irMode = true;
    } else if (arg === '--max-steps' && i + 1 < argv.length) {
      maxSteps = Number(argv[i + 1]) || 5_000_000;
      i += 1;
    } else if (arg === '--cap' && i + 1 < argv.length) {
      capSpecs.push(argv[i + 1]);
      i += 1;
    } else if (!filePath) {
      filePath = arg;
    }
  }

  if (!filePath) {
    process.stderr.write('Usage: node packages/kernel/stdio-entry.mjs [--ir] [--cap id=path]... <file.islx>\n');
    process.exit(1);
  }

  const absPath = resolve(filePath);
  const raw = readFileSync(absPath, 'utf8');

  let programIr;
  if (irMode || absPath.endsWith('.json')) {
    programIr = JSON.parse(raw);
  } else {
    const compiled = compileExecutableIslx(raw);
    if (!compiled.ok) {
      process.stderr.write(
        `ISLX kernel compile error:\n${compiled.errors.map((e) => `  [${e.code}] ${e.message}`).join('\n')}\n`
      );
      process.exit(1);
    }
    programIr = compiled.programIr;
  }

  if (capSpecs.length > 0) {
    const capMap = {};
    for (const spec of capSpecs) {
      const eq = spec.indexOf('=');
      if (eq === -1) continue;
      const capId = spec.slice(0, eq);
      const capPath = resolve(spec.slice(eq + 1));
      const capRaw = readFileSync(capPath, 'utf8');
      if (capPath.endsWith('.json')) {
        const parsed = JSON.parse(capRaw);
        capMap[capId] = parsed.programIr || parsed;
      } else {
        const capComp = compileExecutableIslx(capRaw);
        if (!capComp.ok) {
          process.stderr.write(
            `ISLX capability '${capId}' compile error:\n${capComp.errors.map((e) => `  [${e.code}] ${e.message}`).join('\n')}\n`
          );
          process.exit(1);
        }
        capMap[capId] = capComp.programIr;
      }
    }
    const linked = linkCapabilities(programIr, capMap);
    if (!linked.ok) {
      process.stderr.write(
        `ISLX capability link error:\n${linked.errors.map((e) => `  [${e.code}] ${e.message}`).join('\n')}\n`
      );
      process.exit(1);
    }
    programIr = linked.programIr;
  }

  return { programIr, maxSteps };
}

function main() {
  const { programIr, maxSteps } = loadProgramIrFromArgs(process.argv.slice(2));
  const kernel = createKernelInstance(programIr, { maxSteps });

  let nextEffectId = 1;
  const pendingEffects = new Map();

  function createStdioEffectHandler(callId) {
    return (effectName, args) => {
      const effectId = nextEffectId;
      nextEffectId += 1;
      return new Promise((resolveEffect, rejectEffect) => {
        pendingEffects.set(effectId, { resolve: resolveEffect, reject: rejectEffect });
        writeFrame({
          type: 'effect',
          callId,
          effectId,
          effect: effectName,
          args: args ?? {},
        });
      });
    };
  }

  function handleMessage(msg) {
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'effect_result') {
      const entry = pendingEffects.get(msg.effectId);
      if (entry) {
        pendingEffects.delete(msg.effectId);
        entry.resolve(msg.result);
      }
      return;
    }

    if (msg.type === 'call') {
      const callId = msg.callId;
      const method = msg.method;
      const params = msg.params ?? {};

      // Dispatch asynchronously so nested `call` frames can execute re-entrantly
      // while an outer call is suspended awaiting `effect_result`.
      Promise.resolve()
        .then(async () => {
          if (method === 'ping') {
            return kernel.ping();
          }
          if (method === 'reset') {
            return await kernel.reset(params, createStdioEffectHandler(callId));
          }
          return await kernel.call(method, params, createStdioEffectHandler(callId));
        })
        .then((result) => {
          writeFrame({
            type: 'result',
            callId,
            result: result === undefined ? null : result,
          });
        })
        .catch((err) => {
          writeFrame({
            type: 'error',
            callId,
            code: err?.code || 'KERNEL_ERROR',
            error: String(err?.message || err),
          });
        });
    }
  }

  process.stdin.setEncoding('utf8');
  let buffer = '';

  process.stdin.on('data', (chunk) => {
    buffer += chunk;
    let nl = buffer.indexOf('\n');
    while (nl !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (line.length > 0) {
        try {
          const msg = JSON.parse(line);
          handleMessage(msg);
        } catch (err) {
          process.stderr.write(`Malformed JSON frame ignored: ${err.message}\n`);
        }
      }
      nl = buffer.indexOf('\n');
    }
  });

  process.stdin.on('end', () => {
    if (buffer.trim().length > 0) {
      try {
        handleMessage(JSON.parse(buffer.trim()));
      } catch {
        // ignore trailing partial frame
      }
    }
  });
}

main();
