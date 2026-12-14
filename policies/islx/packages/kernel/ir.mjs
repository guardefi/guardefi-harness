// Canonical ProgramIR representation, deterministic JSON serialization, and SHA-256 hashing.
import { createHash } from 'node:crypto';

export const IR_VERSION = 'islx-ir/v1';
export const ISLX_STDIO_PROTOCOL = 'islx-stdio/v1';

export const STMT_KINDS = Object.freeze([
  'LetStmt',
  'AssignStmt',
  'IfStmt',
  'WhileStmt',
  'ReturnStmt',
  'ExprStmt',
]);

export const EXPR_KINDS = Object.freeze([
  'Literal',
  'Identifier',
  'UnaryExpr',
  'BinaryExpr',
  'ConditionalExpr',
  'CallExpr',
  'PerformExpr',
  'ObjectExpr',
  'ArrayExpr',
  'MemberExpr',
  'IndexExpr',
]);

export function canonicalJson(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  if (typeof value === 'bigint') return JSON.stringify(value.toString(10));
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    const entries = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      entries.push(`${JSON.stringify(k)}:${canonicalJson(value[k])}`);
    }
    return `{${entries.join(',')}}`;
  }
  return 'null';
}

export function sha256Hex(str) {
  return createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function canonicalizeExpr(expr) {
  if (!expr || typeof expr !== 'object') {
    throw new Error('Invalid IR Expr node');
  }
  switch (expr.kind) {
    case 'Literal': {
      const literalType = expr.literalType;
      let value = expr.value;
      if (literalType === 'bigint') {
        value = typeof value === 'bigint' ? value.toString(10) : String(value);
      }
      return { kind: 'Literal', value, literalType };
    }
    case 'Identifier':
      return { kind: 'Identifier', name: String(expr.name) };
    case 'UnaryExpr':
      return { kind: 'UnaryExpr', op: String(expr.op), argument: canonicalizeExpr(expr.argument) };
    case 'BinaryExpr':
      return {
        kind: 'BinaryExpr',
        op: String(expr.op),
        left: canonicalizeExpr(expr.left),
        right: canonicalizeExpr(expr.right),
      };
    case 'ConditionalExpr':
      return {
        kind: 'ConditionalExpr',
        test: canonicalizeExpr(expr.test),
        consequent: canonicalizeExpr(expr.consequent),
        alternate: canonicalizeExpr(expr.alternate),
      };
    case 'CallExpr':
      return {
        kind: 'CallExpr',
        callee: String(expr.callee),
        args: (expr.args || []).map(canonicalizeExpr),
      };
    case 'PerformExpr':
      return {
        kind: 'PerformExpr',
        effect: String(expr.effect),
        args: canonicalizeExpr(expr.args),
      };
    case 'ObjectExpr':
      return {
        kind: 'ObjectExpr',
        properties: (expr.properties || []).map((p) => ({
          key: String(p.key),
          value: canonicalizeExpr(p.value),
        })),
      };
    case 'ArrayExpr':
      return {
        kind: 'ArrayExpr',
        elements: (expr.elements || []).map(canonicalizeExpr),
      };
    case 'MemberExpr':
      return {
        kind: 'MemberExpr',
        object: canonicalizeExpr(expr.object),
        property: String(expr.property),
      };
    case 'IndexExpr':
      return {
        kind: 'IndexExpr',
        object: canonicalizeExpr(expr.object),
        index: canonicalizeExpr(expr.index),
      };
    default:
      throw new Error(`Unknown IR Expr kind: ${expr.kind}`);
  }
}

function canonicalizeStmt(stmt) {
  if (!stmt || typeof stmt !== 'object') {
    throw new Error('Invalid IR Stmt node');
  }
  switch (stmt.kind) {
    case 'LetStmt':
      return {
        kind: 'LetStmt',
        name: String(stmt.name),
        mutable: Boolean(stmt.mutable),
        init: canonicalizeExpr(stmt.init),
      };
    case 'AssignStmt':
      return {
        kind: 'AssignStmt',
        target: canonicalizeExpr(stmt.target),
        value: canonicalizeExpr(stmt.value),
      };
    case 'IfStmt':
      return {
        kind: 'IfStmt',
        test: canonicalizeExpr(stmt.test),
        consequent: (stmt.consequent || []).map(canonicalizeStmt),
        alternate: stmt.alternate === null || stmt.alternate === undefined
          ? null
          : stmt.alternate.map(canonicalizeStmt),
      };
    case 'WhileStmt':
      return {
        kind: 'WhileStmt',
        test: canonicalizeExpr(stmt.test),
        body: (stmt.body || []).map(canonicalizeStmt),
      };
    case 'ReturnStmt':
      return {
        kind: 'ReturnStmt',
        argument: stmt.argument
          ? canonicalizeExpr(stmt.argument)
          : { kind: 'Literal', value: null, literalType: 'null' },
      };
    case 'ExprStmt':
      return {
        kind: 'ExprStmt',
        expression: canonicalizeExpr(stmt.expression),
      };
    default:
      throw new Error(`Unknown IR Stmt kind: ${stmt.kind}`);
  }
}

export function canonicalizeProgramIr(programIr) {
  const domain = String(programIr.domain || 'Unknown');
  const protocol = String(programIr.protocol || ISLX_STDIO_PROTOCOL);
  const imports = (programIr.imports || []).map((imp) => ({
    capId: String(imp.capId),
    alias: String(imp.alias),
  }));
  const stateDecls = (programIr.stateDecls || []).map((sd) => ({
    name: String(sd.name),
    init: canonicalizeExpr(sd.init),
  }));
  const functions = (programIr.functions || []).map((fn) => ({
    kind: 'FnDecl',
    name: String(fn.name),
    exported: Boolean(fn.exported),
    params: (fn.params || []).map(String),
    declaredEffects: [...new Set((fn.declaredEffects || []).map(String))].sort(),
    body: (fn.body || []).map(canonicalizeStmt),
  }));

  const canon = {
    kind: 'Program',
    domain,
    protocol,
    stateDecls,
    functions,
  };
  if (imports.length > 0) {
    canon.imports = imports;
  }
  if (programIr.linked === true) {
    canon.linked = true;
  }
  return canon;
}

export function computeIrHash(programIr) {
  const canon = canonicalizeProgramIr(programIr);
  return sha256Hex(canonicalJson(canon));
}

/**
 * Produces a deterministic structural summary of a ProgramIR (for Lens rendering & diffing).
 */
export function summarizeProgramIr(programIr) {
  const canon = canonicalizeProgramIr(programIr);
  const summarizeFn = (fn) => {
    let loopCount = 0;
    const calls = new Set();
    const performedEffects = new Set();

    const walkExpr = (e) => {
      if (!e) return;
      switch (e.kind) {
        case 'UnaryExpr': walkExpr(e.argument); break;
        case 'BinaryExpr': walkExpr(e.left); walkExpr(e.right); break;
        case 'ConditionalExpr': walkExpr(e.test); walkExpr(e.consequent); walkExpr(e.alternate); break;
        case 'CallExpr':
          calls.add(e.callee);
          for (const a of e.args) walkExpr(a);
          break;
        case 'PerformExpr':
          performedEffects.add(e.effect);
          walkExpr(e.args);
          break;
        case 'ObjectExpr':
          for (const p of e.properties) walkExpr(p.value);
          break;
        case 'ArrayExpr':
          for (const el of e.elements) walkExpr(el);
          break;
        case 'MemberExpr': walkExpr(e.object); break;
        case 'IndexExpr': walkExpr(e.object); walkExpr(e.index); break;
        default: break;
      }
    };

    const walkStmts = (stmts) => {
      for (const s of stmts) {
        switch (s.kind) {
          case 'LetStmt': walkExpr(s.init); break;
          case 'AssignStmt': walkExpr(s.target); walkExpr(s.value); break;
          case 'IfStmt':
            walkExpr(s.test);
            walkStmts(s.consequent);
            if (s.alternate) walkStmts(s.alternate);
            break;
          case 'WhileStmt':
            loopCount += 1;
            walkExpr(s.test);
            walkStmts(s.body);
            break;
          case 'ReturnStmt': walkExpr(s.argument); break;
          case 'ExprStmt': walkExpr(s.expression); break;
          default: break;
        }
      }
    };

    walkStmts(fn.body);
    return {
      name: fn.name,
      exported: fn.exported,
      params: [...fn.params],
      declaredEffects: [...fn.declaredEffects],
      performedEffects: [...performedEffects].sort(),
      loopCount,
      calls: [...calls].sort(),
      stmtCount: fn.body.length,
    };
  };

  return {
    domain: canon.domain,
    protocol: canon.protocol,
    irHash: computeIrHash(canon),
    imports: canon.imports ? canon.imports.map((i) => ({ capId: i.capId, alias: i.alias })) : [],
    linked: Boolean(canon.linked),
    stateFields: canon.stateDecls.map((s) => s.name),
    functions: canon.functions.map(summarizeFn),
  };
}
