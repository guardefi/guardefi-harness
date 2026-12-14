// Executable ISLX Kernel public entrypoint.
// Exports language frontend, static effect checker, canonical IR, reference interpreter,
// and drop-in realization factory compatible with `packages/worlds`.

import { extractImplementationBlock, detectDomainName, tokenize } from './lexer.mjs';
import { parseImplementation } from './parser.mjs';
import {
  IR_VERSION,
  ISLX_STDIO_PROTOCOL,
  STMT_KINDS,
  EXPR_KINDS,
  canonicalizeProgramIr,
  canonicalJson,
  computeIrHash,
  summarizeProgramIr,
} from './ir.mjs';
import {
  I64_MIN,
  I64_MAX,
  WASM_MEMORY_BYTES,
  IslxBytes,
  isIslxBytes,
  INTRINSIC_ARITY,
  INTRINSICS,
  createWasmMemoryIntrinsics,
} from './intrinsics.mjs';
import { typecheckProgramIr } from './typechecker.mjs';
import { createKernelInstance } from './interpreter.mjs';

export {
  extractImplementationBlock,
  detectDomainName,
  tokenize,
  parseImplementation,
  IR_VERSION,
  ISLX_STDIO_PROTOCOL,
  STMT_KINDS,
  EXPR_KINDS,
  canonicalizeProgramIr,
  canonicalJson,
  computeIrHash,
  summarizeProgramIr,
  I64_MIN,
  I64_MAX,
  WASM_MEMORY_BYTES,
  IslxBytes,
  isIslxBytes,
  INTRINSIC_ARITY,
  INTRINSICS,
  createWasmMemoryIntrinsics,
  typecheckProgramIr,
  createKernelInstance,
};

function resolveCapabilityIrEntry(capId, capabilityIrMap) {
  if (!capabilityIrMap) return null;
  if (typeof capabilityIrMap.resolve === 'function') {
    const found = capabilityIrMap.resolve(capId);
    if (!found) return null;
    return found.programIr || found;
  }
  if (typeof capabilityIrMap.getIrMap === 'function') {
    const map = capabilityIrMap.getIrMap();
    const entry = map && Object.prototype.hasOwnProperty.call(map, capId) ? map[capId] : null;
    return entry ? (entry.programIr || entry) : null;
  }
  if (capabilityIrMap instanceof Map) {
    const entry = capabilityIrMap.get(capId);
    return entry ? (entry.programIr || entry) : null;
  }
  if (typeof capabilityIrMap === 'object') {
    const entry = Object.prototype.hasOwnProperty.call(capabilityIrMap, capId)
      ? capabilityIrMap[capId]
      : null;
    return entry ? (entry.programIr || entry) : null;
  }
  return null;
}

function hasUnlinkedCapabilityCalls(programIr) {
  let found = false;
  const walkExpr = (e) => {
    if (!e || found) return;
    switch (e.kind) {
      case 'CallExpr':
        if (typeof e.callee === 'string' && e.callee.includes('.')) {
          found = true;
          return;
        }
        for (const a of e.args || []) walkExpr(a);
        break;
      case 'UnaryExpr': walkExpr(e.argument); break;
      case 'BinaryExpr': walkExpr(e.left); walkExpr(e.right); break;
      case 'ConditionalExpr': walkExpr(e.test); walkExpr(e.consequent); walkExpr(e.alternate); break;
      case 'PerformExpr': walkExpr(e.args); break;
      case 'ObjectExpr': for (const p of e.properties || []) walkExpr(p.value); break;
      case 'ArrayExpr': for (const el of e.elements || []) walkExpr(el); break;
      case 'MemberExpr': walkExpr(e.object); break;
      case 'IndexExpr': walkExpr(e.object); walkExpr(e.index); break;
      default: break;
    }
  };
  const walkStmts = (stmts) => {
    for (const s of stmts || []) {
      if (found) return;
      switch (s.kind) {
        case 'LetStmt': walkExpr(s.init); break;
        case 'AssignStmt': walkExpr(s.target); walkExpr(s.value); break;
        case 'IfStmt':
          walkExpr(s.test);
          walkStmts(s.consequent);
          if (s.alternate) walkStmts(s.alternate);
          break;
        case 'WhileStmt':
          walkExpr(s.test);
          walkStmts(s.body);
          break;
        case 'ReturnStmt': walkExpr(s.argument); break;
        case 'ExprStmt': walkExpr(s.expression); break;
        default: break;
      }
    }
  };
  for (const sd of programIr.stateDecls || []) walkExpr(sd.init);
  for (const fn of programIr.functions || []) walkStmts(fn.body);
  return found;
}

/**
 * Links imported capabilities into a self-contained, statically verified ProgramIR:
 * - Alpha-renames each imported capability's stateDecls & functions to `__cap_${alias}_${name}`
 *   (`exported: false`; transitive nested capabilities use `__cap_${parent}__${childAlias}_${name}`).
 * - Rewrites `alias.fnName(...)` calls to `__cap_${alias}_${fnName}(...)`.
 * - Detects circular imports (`CIRCULAR_CAPABILITY_IMPORT`), missing capabilities (`MISSING_CAPABILITY`),
 *   and calls to missing/non-exported capability functions (`UNKNOWN_CAPABILITY_FUNCTION`).
 * - Runs `typecheckProgramIr` transitive effect checking across the entire linked ProgramIR
 *   (catching `UNDECLARED_EFFECT_IN_FN` across capability boundaries!).
 */
export function linkCapabilities(
  programIr,
  capabilityIrMap = null,
  { declaredEffects = null } = {}
) {
  const canonRoot = canonicalizeProgramIr(programIr);
  const rootImports = canonRoot.imports || [];

  // Idempotent fast-path if already linked or no imports exist
  if (rootImports.length === 0 || (canonRoot.linked === true && !hasUnlinkedCapabilityCalls(canonRoot))) {
    const check = typecheckProgramIr(canonRoot, { declaredEffects });
    if (!check.ok) {
      return {
        ok: false,
        errors: check.errors,
        programIr: null,
        irHash: null,
        linkedCapabilities: [],
      };
    }
    return {
      ok: true,
      errors: [],
      programIr: canonRoot,
      irHash: computeIrHash(canonRoot),
      linkedCapabilities: [],
    };
  }

  const errors = [];
  const mergedStateDecls = [];
  const mergedFunctions = [];
  const linkedCapabilities = [];

  function isShadowed(shadowStack, name) {
    for (let i = shadowStack.length - 1; i >= 0; i -= 1) {
      if (shadowStack[i].has(name)) return true;
    }
    return false;
  }

  function rewriteExpr(expr, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx) {
    if (!expr || typeof expr !== 'object') return expr;
    switch (expr.kind) {
      case 'Literal':
        return { kind: 'Literal', value: expr.value, literalType: expr.literalType };
      case 'Identifier':
        if (!isShadowed(shadowStack, expr.name) && stateRenames.has(expr.name)) {
          return { kind: 'Identifier', name: stateRenames.get(expr.name) };
        }
        return { kind: 'Identifier', name: expr.name };
      case 'UnaryExpr':
        return {
          kind: 'UnaryExpr',
          op: expr.op,
          argument: rewriteExpr(expr.argument, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
        };
      case 'BinaryExpr':
        return {
          kind: 'BinaryExpr',
          op: expr.op,
          left: rewriteExpr(expr.left, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          right: rewriteExpr(expr.right, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
        };
      case 'ConditionalExpr':
        return {
          kind: 'ConditionalExpr',
          test: rewriteExpr(expr.test, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          consequent: rewriteExpr(expr.consequent, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          alternate: rewriteExpr(expr.alternate, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
        };
      case 'CallExpr': {
        const rewrittenArgs = (expr.args || []).map((a) =>
          rewriteExpr(a, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx)
        );
        let nextCallee = expr.callee;
        if (typeof nextCallee === 'string' && nextCallee.includes('.')) {
          const dotIdx = nextCallee.indexOf('.');
          const alias = nextCallee.slice(0, dotIdx);
          const fnName = nextCallee.slice(dotIdx + 1);
          const aliasInfo = aliasExportsMap.get(alias);
          if (!aliasInfo) {
            errors.push({
              code: 'UNKNOWN_CAPABILITY_ALIAS',
              message: `Unknown capability alias '${alias}' in call '${nextCallee}'`,
              alias,
              callee: nextCallee,
              ...ctx,
            });
          } else if (!aliasInfo.exportedFns.has(fnName)) {
            errors.push({
              code: 'UNKNOWN_CAPABILITY_FUNCTION',
              message: `Capability '${aliasInfo.capId}' (alias '${alias}') does not export function '${fnName}'`,
              capId: aliasInfo.capId,
              alias,
              fnName,
              ...ctx,
            });
          } else {
            nextCallee = aliasInfo.exportedFns.get(fnName);
          }
        } else if (fnRenames.has(nextCallee)) {
          nextCallee = fnRenames.get(nextCallee);
        }
        return {
          kind: 'CallExpr',
          callee: nextCallee,
          args: rewrittenArgs,
        };
      }
      case 'PerformExpr':
        return {
          kind: 'PerformExpr',
          effect: expr.effect,
          args: rewriteExpr(expr.args, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
        };
      case 'ObjectExpr':
        return {
          kind: 'ObjectExpr',
          properties: (expr.properties || []).map((p) => ({
            key: p.key,
            value: rewriteExpr(p.value, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          })),
        };
      case 'ArrayExpr':
        return {
          kind: 'ArrayExpr',
          elements: (expr.elements || []).map((el) =>
            rewriteExpr(el, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx)
          ),
        };
      case 'MemberExpr':
        return {
          kind: 'MemberExpr',
          object: rewriteExpr(expr.object, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          property: expr.property,
        };
      case 'IndexExpr':
        return {
          kind: 'IndexExpr',
          object: rewriteExpr(expr.object, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          index: rewriteExpr(expr.index, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
        };
      default:
        return expr;
    }
  }

  function rewriteBlock(stmts, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx) {
    const blockShadow = new Set();
    shadowStack.push(blockShadow);
    const out = [];
    for (const stmt of stmts || []) {
      switch (stmt.kind) {
        case 'LetStmt': {
          const init = rewriteExpr(stmt.init, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx);
          blockShadow.add(stmt.name);
          out.push({ kind: 'LetStmt', name: stmt.name, mutable: stmt.mutable, init });
          break;
        }
        case 'AssignStmt':
          out.push({
            kind: 'AssignStmt',
            target: rewriteExpr(stmt.target, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
            value: rewriteExpr(stmt.value, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          });
          break;
        case 'IfStmt':
          out.push({
            kind: 'IfStmt',
            test: rewriteExpr(stmt.test, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
            consequent: rewriteBlock(stmt.consequent, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
            alternate: stmt.alternate === null
              ? null
              : rewriteBlock(stmt.alternate, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          });
          break;
        case 'WhileStmt':
          out.push({
            kind: 'WhileStmt',
            test: rewriteExpr(stmt.test, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
            body: rewriteBlock(stmt.body, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          });
          break;
        case 'ReturnStmt':
          out.push({
            kind: 'ReturnStmt',
            argument: rewriteExpr(stmt.argument, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          });
          break;
        case 'ExprStmt':
          out.push({
            kind: 'ExprStmt',
            expression: rewriteExpr(stmt.expression, stateRenames, fnRenames, aliasExportsMap, shadowStack, ctx),
          });
          break;
        default:
          out.push(stmt);
      }
    }
    shadowStack.pop();
    return out;
  }

  function expandModule(modIr, prefix, stack, isRoot) {
    const aliasExportsMap = new Map();
    const seenAliases = new Set();

    for (const imp of modIr.imports || []) {
      if (seenAliases.has(imp.alias)) {
        errors.push({
          code: 'DUPLICATE_CAPABILITY_ALIAS',
          message: `Duplicate capability alias '${imp.alias}'`,
          alias: imp.alias,
          capId: imp.capId,
        });
        continue;
      }
      seenAliases.add(imp.alias);

      if (stack.includes(imp.capId)) {
        const cycle = [...stack, imp.capId];
        errors.push({
          code: 'CIRCULAR_CAPABILITY_IMPORT',
          message: `Circular capability import detected: ${cycle.join(' -> ')}`,
          capId: imp.capId,
          cycle,
        });
        continue;
      }

      const rawCapIr = resolveCapabilityIrEntry(imp.capId, capabilityIrMap);
      if (!rawCapIr) {
        errors.push({
          code: 'MISSING_CAPABILITY',
          message: `Capability '${imp.capId}' (alias '${imp.alias}') could not be resolved`,
          capId: imp.capId,
          alias: imp.alias,
        });
        continue;
      }

      const capIr = canonicalizeProgramIr(rawCapIr);
      const childPrefix = isRoot
        ? `__cap_${imp.alias}_`
        : `${prefix}_${imp.alias}_`;

      const childExports = expandModule(capIr, childPrefix, [...stack, imp.capId], false);
      aliasExportsMap.set(imp.alias, {
        capId: imp.capId,
        exportedFns: childExports,
      });

      linkedCapabilities.push({
        capId: imp.capId,
        alias: imp.alias,
        prefix: childPrefix,
        irHash: computeIrHash(capIr),
        exportedFunctions: [...childExports.keys()].sort(),
      });
    }

    const stateRenames = new Map();
    const fnRenames = new Map();
    const exportedFns = new Map();

    for (const sd of modIr.stateDecls || []) {
      if (!isRoot) {
        stateRenames.set(sd.name, `${prefix}${sd.name}`);
      }
    }
    for (const fn of modIr.functions || []) {
      const targetName = isRoot ? fn.name : `${prefix}${fn.name}`;
      if (!isRoot) {
        fnRenames.set(fn.name, targetName);
      }
      if (fn.exported) {
        exportedFns.set(fn.name, targetName);
      }
    }

    for (const sd of modIr.stateDecls || []) {
      mergedStateDecls.push({
        name: isRoot ? sd.name : stateRenames.get(sd.name),
        init: rewriteExpr(sd.init, stateRenames, fnRenames, aliasExportsMap, [], {
          module: modIr.domain,
          state: sd.name,
        }),
      });
    }

    for (const fn of modIr.functions || []) {
      const paramShadow = new Set(fn.params || []);
      mergedFunctions.push({
        kind: 'FnDecl',
        name: isRoot ? fn.name : fnRenames.get(fn.name),
        exported: isRoot ? Boolean(fn.exported) : false,
        params: [...(fn.params || [])],
        declaredEffects: [...(fn.declaredEffects || [])],
        body: rewriteBlock(fn.body, stateRenames, fnRenames, aliasExportsMap, [paramShadow], {
          module: modIr.domain,
          function: fn.name,
        }),
      });
    }

    return exportedFns;
  }

  expandModule(canonRoot, '', [canonRoot.domain], true);

  if (errors.length > 0) {
    return {
      ok: false,
      errors,
      programIr: null,
      irHash: null,
      linkedCapabilities: [],
    };
  }

  const linkedIr = canonicalizeProgramIr({
    kind: 'Program',
    domain: canonRoot.domain,
    protocol: canonRoot.protocol,
    imports: rootImports,
    linked: true,
    stateDecls: mergedStateDecls,
    functions: mergedFunctions,
  });

  const check = typecheckProgramIr(linkedIr, { declaredEffects });
  if (!check.ok) {
    return {
      ok: false,
      errors: check.errors,
      programIr: null,
      irHash: null,
      linkedCapabilities: [],
    };
  }

  return {
    ok: true,
    errors: [],
    programIr: linkedIr,
    irHash: computeIrHash(linkedIr),
    linkedCapabilities,
  };
}

/**
 * Compiles either a full `.islx` source (containing `domain ... { ... }` + `implementation { ... }`)
 * or a standalone `implementation` body into a statically checked, canonical `ProgramIR`.
 * When `capabilityIrMap` or `capabilityRegistry` is provided and the program declares
 * `use capability "..." as ...;`, links and transitively effect-checks all capabilities.
 */
export function compileExecutableIslx(
  islxOrImplSource,
  {
    domain = undefined,
    declaredEffects = null,
    capabilityIrMap = null,
    capabilityRegistry = null,
  } = {}
) {
  const raw = String(islxOrImplSource ?? '');
  const detectedDomain = detectDomainName(raw);
  const resolvedDomain = domain !== undefined && domain !== null ? String(domain) : (detectedDomain || 'Unknown');

  let implSource = raw;
  try {
    const extracted = extractImplementationBlock(raw);
    if (extracted.hasImplementation) {
      implSource = extracted.implementationSource;
    }
  } catch (err) {
    return {
      ok: false,
      errors: [{ code: err.code || 'PARSE_ERROR', message: err.message }],
      programIr: null,
      irHash: null,
    };
  }

  let ast;
  try {
    ast = parseImplementation(implSource, { domain: resolvedDomain });
  } catch (err) {
    return {
      ok: false,
      errors: [
        {
          code: err.code || 'PARSE_ERROR',
          message: err.message,
          line: err.line ?? null,
          col: err.col ?? null,
        },
      ],
      programIr: null,
      irHash: null,
    };
  }

  const canonIr = canonicalizeProgramIr(ast);
  const capSource = capabilityIrMap || capabilityRegistry;
  if (capSource && (canonIr.imports || []).length > 0) {
    return linkCapabilities(canonIr, capSource, { declaredEffects });
  }

  const check = typecheckProgramIr(canonIr, { declaredEffects });
  if (!check.ok) {
    return {
      ok: false,
      errors: check.errors,
      programIr: null,
      irHash: null,
    };
  }

  const irHash = computeIrHash(canonIr);
  return {
    ok: true,
    errors: [],
    programIr: canonIr,
    irHash,
  };
}

function createEffectBridgeFromCtx(ctx, fallbackHandler = null) {
  if (typeof ctx === 'function') {
    return ctx;
  }
  if (!ctx || typeof ctx !== 'object') {
    return fallbackHandler;
  }
  const effects = ctx.effects;
  if (!effects || typeof effects !== 'object') {
    return fallbackHandler;
  }

  return async (effectName, rawArgs) => {
    const fn = effects[effectName];
    if (typeof fn !== 'function') {
      return {
        ok: false,
        status: 'blocked',
        code: 'undeclared-effect',
        effect: effectName,
      };
    }

    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
    switch (effectName) {
      case 'reserve': {
        const payload = args.payload && typeof args.payload === 'object'
          ? { key: args.key, ...args.payload, ...args }
          : args;
        return await fn(payload);
      }
      case 'submit': {
        const key = args.key;
        const payload = args.payload && typeof args.payload === 'object'
          ? args.payload
          : { sender: args.sender, recipient: args.recipient, amount: args.amount };
        return await fn(key, payload);
      }
      case 'lookup': {
        const key = typeof rawArgs === 'string' ? rawArgs : args.key;
        return await fn(key);
      }
      case 'settle': {
        const key = args.key;
        const resolution = args.resolution && typeof args.resolution === 'object'
          ? args.resolution
          : args.payload && typeof args.payload === 'object'
            ? args.payload
            : args;
        return await fn(key, resolution);
      }
      case 'readJournal':
        return await fn();
      case 'writeJournal': {
        const data = Object.prototype.hasOwnProperty.call(args, 'data') ? args.data : rawArgs;
        return await fn(data);
      }
      case 'now':
        return await fn();
      default:
        return await fn(rawArgs);
    }
  };
}

function isWorldCtxLike(x) {
  return (
    typeof x === 'function' ||
    (x !== null && typeof x === 'object' && x.effects && typeof x.effects === 'object')
  );
}

/**
 * Drop-in realization factory compatible with `packages/worlds`
 * (Ledger World, Codec World, VM World).
 */
export function createKernelRealizationFactory(programIr, options = {}) {
  const defaultHandler = typeof options.effectHandler === 'function' ? options.effectHandler : null;
  const sharedInstance = createKernelInstance(programIr, options);

  function makeHandle(inst) {
    const handle = {
      async ping() {
        return inst.ping();
      },
      async reset(params = {}, ctx = null) {
        return await inst.reset(params, createEffectBridgeFromCtx(ctx, defaultHandler));
      },
      async call(method, params = {}, ctx = null) {
        return await inst.call(method, params, createEffectBridgeFromCtx(ctx, defaultHandler));
      },
      async callArgs(method, argsArray = [], ctx = null) {
        return await inst.callArgs(method, argsArray, createEffectBridgeFromCtx(ctx, defaultHandler));
      },
      memory: inst.memory,
      async transfer(ctx, req) {
        return await inst.call('transfer', req, createEffectBridgeFromCtx(ctx, defaultHandler));
      },
      async onWebhook(ctx, webhookEvent) {
        return await inst.call('onWebhook', webhookEvent, createEffectBridgeFromCtx(ctx, defaultHandler));
      },
      async recover(ctx) {
        return await inst.call('recover', {}, createEffectBridgeFromCtx(ctx, defaultHandler));
      },
      async inspectState(arg0 = {}, arg1 = null) {
        if (arg1 !== null && isWorldCtxLike(arg0)) {
          return await inst.call('inspectState', arg1, createEffectBridgeFromCtx(arg0, defaultHandler));
        }
        if (arg1 === null && isWorldCtxLike(arg0)) {
          return await inst.call('inspectState', {}, createEffectBridgeFromCtx(arg0, defaultHandler));
        }
        return await inst.call('inspectState', arg0 ?? {}, createEffectBridgeFromCtx(arg1, defaultHandler));
      },
      async encode(params) {
        return await inst.call('encode', params);
      },
      async decode(params) {
        return await inst.call('decode', params);
      },
      async execute(arg0, arg1 = null) {
        // Supports both `execute(params)`, `execute(params, ctx)`, and `execute(ctx, params)`
        if (arg1 !== null && isWorldCtxLike(arg0)) {
          return await inst.call('execute', arg1, createEffectBridgeFromCtx(arg0, defaultHandler));
        }
        return await inst.call('execute', arg0 ?? {}, createEffectBridgeFromCtx(arg1, defaultHandler));
      },
      getSecurityViolations() {
        return [];
      },
    };

    // Also bind any additional exported functions dynamically
    for (const fn of programIr.functions || []) {
      if (fn.exported && !Object.prototype.hasOwnProperty.call(handle, fn.name)) {
        handle[fn.name] = async (arg0 = {}, arg1 = null) => {
          if (arg1 !== null && isWorldCtxLike(arg0)) {
            return await inst.call(fn.name, arg1, createEffectBridgeFromCtx(arg0, defaultHandler));
          }
          if (arg1 === null && isWorldCtxLike(arg0)) {
            return await inst.call(fn.name, {}, createEffectBridgeFromCtx(arg0, defaultHandler));
          }
          return await inst.call(fn.name, arg0 ?? {}, createEffectBridgeFromCtx(arg1, defaultHandler));
        };
      }
    }

    return handle;
  }

  const factory = async function kernelRealizationFactory(initialBalances = null) {
    const inst = createKernelInstance(programIr, options);
    const resetParams = initialBalances ? { initialBalances } : {};
    await inst.reset(resetParams);
    return makeHandle(inst);
  };

  factory.ping = async () => sharedInstance.ping();
  factory.reset = async (params = {}, ctx = null) =>
    sharedInstance.reset(params, createEffectBridgeFromCtx(ctx, defaultHandler));
  factory.encode = async (params) => sharedInstance.call('encode', params);
  factory.decode = async (params) => sharedInstance.call('decode', params);
  factory.execute = async (arg0, arg1 = null) => {
    if (arg1 !== null && isWorldCtxLike(arg0)) {
      return await sharedInstance.call('execute', arg1, createEffectBridgeFromCtx(arg0, defaultHandler));
    }
    return await sharedInstance.call('execute', arg0 ?? {}, createEffectBridgeFromCtx(arg1, defaultHandler));
  };
  factory.call = async (method, params = {}, ctx = null) =>
    sharedInstance.call(method, params, createEffectBridgeFromCtx(ctx, defaultHandler));
  factory.dispose = () => {};
  factory.getSecurityViolations = () => [];
  factory.programIr = programIr;

  return factory;
}
