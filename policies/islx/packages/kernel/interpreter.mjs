// High-performance Reference Interpreter for Executable ISLX ProgramIR.
// Supports async algebraic effects (`await perform(...)`), re-entrant calls,
// synchronous fast-path for pure subtrees, fuel ceiling (`KERNEL_FUEL_EXHAUSTED`),
// and call-depth ceiling (`KERNEL_CALL_DEPTH_EXCEEDED`).
import {
  INTRINSICS,
  IslxBytes,
  WASM_MEMORY_BYTES,
  createWasmMemoryIntrinsics,
} from './intrinsics.mjs';
import { ISLX_STDIO_PROTOCOL } from './ir.mjs';

const RETURN_TAG = Symbol('ISLX_RETURN');

function makeReturn(value) {
  return { [RETURN_TAG]: true, value };
}

function isReturn(x) {
  return x !== null && typeof x === 'object' && x[RETURN_TAG] === true;
}

function isTruthy(v) {
  return Boolean(v);
}

function valuesEqual(a, b) {
  if (a === b) return true;
  if (typeof a === 'number' && typeof b === 'bigint') {
    return Number.isInteger(a) && BigInt(a) === b;
  }
  if (typeof a === 'bigint' && typeof b === 'number') {
    return Number.isInteger(b) && a === BigInt(b);
  }
  return false;
}

function compareValues(a, b) {
  if (typeof a === 'string' && typeof b === 'string') {
    return a < b ? -1 : a > b ? 1 : 0;
  }
  if (typeof a === 'bigint' || typeof b === 'bigint') {
    const A = typeof a === 'bigint' ? a : BigInt(Math.trunc(Number(a)));
    const B = typeof b === 'bigint' ? b : BigInt(Math.trunc(Number(b)));
    return A < B ? -1 : A > B ? 1 : 0;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

function evalUnaryOp(op, val) {
  switch (op) {
    case '!':
      return !isTruthy(val);
    case '-':
      if (typeof val === 'bigint') return BigInt.asIntN(64, -val);
      return -val === 0 ? 0 : -val;
    case '~':
      if (typeof val === 'bigint') return BigInt.asIntN(64, ~val);
      return ~val;
    default:
      throw new Error(`Unsupported unary operator '${op}'`);
  }
}

function evalBinaryOp(op, left, right) {
  switch (op) {
    case '+':
      if (typeof left === 'string' || typeof right === 'string') {
        return String(left) + String(right);
      }
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A + B);
      }
      return left + right;

    case '-':
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A - B);
      }
      return left - right;

    case '*':
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A * B);
      }
      return left * right;

    case '/': {
      if (right === 0 || right === 0n) {
        const err = new RangeError('DIVISION_BY_ZERO: integer division by zero');
        err.code = 'DIVISION_BY_ZERO';
        throw err;
      }
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A / B);
      }
      const q = Math.trunc(left / right);
      return q === 0 ? 0 : q;
    }

    case '%': {
      if (right === 0 || right === 0n) {
        const err = new RangeError('DIVISION_BY_ZERO: integer modulo by zero');
        err.code = 'DIVISION_BY_ZERO';
        throw err;
      }
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A % B);
      }
      const r = left % right;
      return r === 0 ? 0 : r;
    }

    case '===':
    case '==':
      return valuesEqual(left, right);

    case '!==':
    case '!=':
      return !valuesEqual(left, right);

    case '<':
      return compareValues(left, right) < 0;
    case '<=':
      return compareValues(left, right) <= 0;
    case '>':
      return compareValues(left, right) > 0;
    case '>=':
      return compareValues(left, right) >= 0;

    case '&':
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A & B);
      }
      return left & right;

    case '|':
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A | B);
      }
      return left | right;

    case '^':
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A ^ B);
      }
      return left ^ right;

    case '<<':
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A << (B & 63n));
      }
      return left << right;

    case '>>':
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, A >> (B & 63n));
      }
      return left >> right;

    case '>>>':
      if (typeof left === 'bigint' || typeof right === 'bigint') {
        const A = typeof left === 'bigint' ? left : BigInt(Math.trunc(Number(left)));
        const B = typeof right === 'bigint' ? right : BigInt(Math.trunc(Number(right)));
        return BigInt.asIntN(64, BigInt.asUintN(64, A) >> (B & 63n));
      }
      return left >>> right;

    default:
      throw new Error(`Unsupported binary operator '${op}'`);
  }
}

function getMember(obj, prop) {
  if (obj === null || obj === undefined) {
    throw new TypeError(`Cannot read property '${prop}' of null`);
  }
  if (typeof obj === 'object' && !Array.isArray(obj) && !(obj instanceof IslxBytes)) {
    if (!Object.prototype.hasOwnProperty.call(obj, prop)) {
      return null;
    }
    const val = obj[prop];
    return val === undefined ? null : val;
  }
  throw new TypeError(`Cannot read property '${prop}' of non-object`);
}

function setMember(obj, prop, val) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj) || obj instanceof IslxBytes) {
    throw new TypeError(`Cannot set property '${prop}' on non-object`);
  }
  obj[prop] = val;
}

function getIndex(obj, idx) {
  if (obj === null || obj === undefined) {
    throw new TypeError('Cannot index into null');
  }
  if (Array.isArray(obj)) {
    const i = typeof idx === 'bigint' ? Number(idx) : Math.trunc(Number(idx));
    if (i < 0 || i >= obj.length) return null;
    const val = obj[i];
    return val === undefined ? null : val;
  }
  if (obj instanceof IslxBytes) {
    const i = typeof idx === 'bigint' ? Number(idx) : Math.trunc(Number(idx));
    return obj.get(i);
  }
  if (typeof obj === 'string') {
    const i = typeof idx === 'bigint' ? Number(idx) : Math.trunc(Number(idx));
    return i >= 0 && i < obj.length ? obj[i] : null;
  }
  if (typeof obj === 'object') {
    const key = String(idx);
    if (!Object.prototype.hasOwnProperty.call(obj, key)) return null;
    const val = obj[key];
    return val === undefined ? null : val;
  }
  throw new TypeError(`Cannot index into value of type ${typeof obj}`);
}

function setIndex(obj, idx, val) {
  if (obj === null || obj === undefined) {
    throw new TypeError('Cannot assign index on null');
  }
  if (Array.isArray(obj)) {
    const i = typeof idx === 'bigint' ? Number(idx) : Math.trunc(Number(idx));
    if (i < 0) throw new RangeError(`Array index ${i} out of bounds`);
    obj[i] = val;
    return;
  }
  if (obj instanceof IslxBytes) {
    const i = typeof idx === 'bigint' ? Number(idx) : Math.trunc(Number(idx));
    const b = typeof val === 'bigint' ? Number(val & 0xffn) : (Math.trunc(Number(val)) & 0xff);
    obj.set(i, b);
    return;
  }
  if (typeof obj === 'object') {
    obj[String(idx)] = val;
    return;
  }
  throw new TypeError(`Cannot assign index on value of type ${typeof obj}`);
}

function envGet(env, name) {
  let cur = env;
  while (cur !== null) {
    if (Object.prototype.hasOwnProperty.call(cur.vars, name)) {
      return cur.vars[name];
    }
    cur = cur.parent;
  }
  throw new ReferenceError(`UNDECLARED_IDENTIFIER: '${name}'`);
}

function envSet(env, name, val) {
  let cur = env;
  while (cur !== null) {
    if (Object.prototype.hasOwnProperty.call(cur.vars, name)) {
      cur.vars[name] = val;
      return;
    }
    cur = cur.parent;
  }
  throw new ReferenceError(`UNDECLARED_IDENTIFIER: '${name}'`);
}

/**
 * Analyzes which functions & AST nodes may suspend on `perform(...)`,
 * allowing pure functions and pure sub-expressions to run on a fast synchronous path.
 */
function analyzeAsyncSubtrees(programIr) {
  const fnMap = new Map();
  const asyncFns = new Set();

  for (const fn of programIr.functions || []) {
    fnMap.set(fn.name, fn);
    if ((fn.declaredEffects || []).length > 0) {
      asyncFns.add(fn.name);
    }
  }

  // Also detect any PerformExpr or transitive call even if invoked on un-typechecked IR
  const directCalls = new Map();
  for (const fn of programIr.functions || []) {
    const calls = new Set();
    directCalls.set(fn.name, calls);
    const scanExpr = (e) => {
      if (!e) return;
      switch (e.kind) {
        case 'PerformExpr':
          asyncFns.add(fn.name);
          scanExpr(e.args);
          break;
        case 'CallExpr':
          if (fnMap.has(e.callee)) calls.add(e.callee);
          for (const a of e.args || []) scanExpr(a);
          break;
        case 'UnaryExpr': scanExpr(e.argument); break;
        case 'BinaryExpr': scanExpr(e.left); scanExpr(e.right); break;
        case 'ConditionalExpr': scanExpr(e.test); scanExpr(e.consequent); scanExpr(e.alternate); break;
        case 'ObjectExpr': for (const p of e.properties || []) scanExpr(p.value); break;
        case 'ArrayExpr': for (const el of e.elements || []) scanExpr(el); break;
        case 'MemberExpr': scanExpr(e.object); break;
        case 'IndexExpr': scanExpr(e.object); scanExpr(e.index); break;
        default: break;
      }
    };
    const scanStmts = (stmts) => {
      for (const s of stmts || []) {
        switch (s.kind) {
          case 'LetStmt': scanExpr(s.init); break;
          case 'AssignStmt': scanExpr(s.target); scanExpr(s.value); break;
          case 'IfStmt':
            scanExpr(s.test);
            scanStmts(s.consequent);
            if (s.alternate) scanStmts(s.alternate);
            break;
          case 'WhileStmt':
            scanExpr(s.test);
            scanStmts(s.body);
            break;
          case 'ReturnStmt': scanExpr(s.argument); break;
          case 'ExprStmt': scanExpr(s.expression); break;
          default: break;
        }
      }
    };
    scanStmts(fn.body);
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const [name, calls] of directCalls.entries()) {
      if (asyncFns.has(name)) continue;
      for (const c of calls) {
        if (asyncFns.has(c)) {
          asyncFns.add(name);
          changed = true;
          break;
        }
      }
    }
  }

  const asyncNodes = new WeakSet();

  const markExpr = (e) => {
    if (!e) return false;
    let isAsync = false;
    switch (e.kind) {
      case 'PerformExpr':
        markExpr(e.args);
        isAsync = true;
        break;
      case 'CallExpr':
        if (asyncFns.has(e.callee)) isAsync = true;
        for (const a of e.args || []) {
          if (markExpr(a)) isAsync = true;
        }
        break;
      case 'UnaryExpr':
        isAsync = markExpr(e.argument);
        break;
      case 'BinaryExpr': {
        const l = markExpr(e.left);
        const r = markExpr(e.right);
        isAsync = l || r;
        break;
      }
      case 'ConditionalExpr': {
        const t = markExpr(e.test);
        const c = markExpr(e.consequent);
        const a = markExpr(e.alternate);
        isAsync = t || c || a;
        break;
      }
      case 'ObjectExpr':
        for (const p of e.properties || []) {
          if (markExpr(p.value)) isAsync = true;
        }
        break;
      case 'ArrayExpr':
        for (const el of e.elements || []) {
          if (markExpr(el)) isAsync = true;
        }
        break;
      case 'MemberExpr':
        isAsync = markExpr(e.object);
        break;
      case 'IndexExpr': {
        const o = markExpr(e.object);
        const idx = markExpr(e.index);
        isAsync = o || idx;
        break;
      }
      default:
        break;
    }
    if (isAsync) asyncNodes.add(e);
    return isAsync;
  };

  const markStmt = (s) => {
    if (!s) return false;
    let isAsync = false;
    switch (s.kind) {
      case 'LetStmt':
        isAsync = markExpr(s.init);
        break;
      case 'AssignStmt': {
        const t = markExpr(s.target);
        const v = markExpr(s.value);
        isAsync = t || v;
        break;
      }
      case 'IfStmt': {
        const t = markExpr(s.test);
        let c = false;
        for (const cs of s.consequent || []) {
          if (markStmt(cs)) c = true;
        }
        let a = false;
        for (const as of s.alternate || []) {
          if (markStmt(as)) a = true;
        }
        isAsync = t || c || a;
        break;
      }
      case 'WhileStmt': {
        const t = markExpr(s.test);
        let b = false;
        for (const bs of s.body || []) {
          if (markStmt(bs)) b = true;
        }
        isAsync = t || b;
        break;
      }
      case 'ReturnStmt':
        isAsync = markExpr(s.argument);
        break;
      case 'ExprStmt':
        isAsync = markExpr(s.expression);
        break;
      default:
        break;
    }
    if (isAsync) asyncNodes.add(s);
    return isAsync;
  };

  for (const fn of programIr.functions || []) {
    for (const s of fn.body || []) {
      markStmt(s);
    }
  }

  return { fnMap, asyncFns, asyncNodes };
}

/**
 * Instantiates a stateful executable ISLX kernel runtime from a canonical ProgramIR.
 */
export function createKernelInstance(
  programIr,
  { maxSteps = 5_000_000, maxCallDepth = 128 } = {}
) {
  const { fnMap, asyncFns, asyncNodes } = analyzeAsyncSubtrees(programIr);
  const exportedFns = new Map();
  for (const fn of programIr.functions || []) {
    if (fn.exported) exportedFns.set(fn.name, fn);
  }

  let stateEnv = { vars: Object.create(null), parent: null };
  const memory = new Uint8Array(WASM_MEMORY_BYTES);
  const instanceIntrinsics = {
    ...INTRINSICS,
    ...createWasmMemoryIntrinsics(memory),
  };

  function tick(ctx) {
    ctx.steps += 1;
    if (ctx.steps > ctx.maxSteps) {
      const err = new Error(
        `KERNEL_FUEL_EXHAUSTED: execution exceeded maxSteps (${ctx.maxSteps})`
      );
      err.code = 'KERNEL_FUEL_EXHAUSTED';
      throw err;
    }
  }

  // --- Synchronous fast path ---
  function evalExprSync(expr, env, ctx) {
    switch (expr.kind) {
      case 'Literal':
        if (expr.literalType === 'bigint') {
          return BigInt(expr.value);
        }
        return expr.value;

      case 'Identifier':
        return envGet(env, expr.name);

      case 'UnaryExpr':
        return evalUnaryOp(expr.op, evalExprSync(expr.argument, env, ctx));

      case 'BinaryExpr': {
        const op = expr.op;
        if (op === '&&') {
          const l = evalExprSync(expr.left, env, ctx);
          return isTruthy(l) ? evalExprSync(expr.right, env, ctx) : l;
        }
        if (op === '||') {
          const l = evalExprSync(expr.left, env, ctx);
          return isTruthy(l) ? l : evalExprSync(expr.right, env, ctx);
        }
        const l = evalExprSync(expr.left, env, ctx);
        const r = evalExprSync(expr.right, env, ctx);
        return evalBinaryOp(op, l, r);
      }

      case 'ConditionalExpr':
        return isTruthy(evalExprSync(expr.test, env, ctx))
          ? evalExprSync(expr.consequent, env, ctx)
          : evalExprSync(expr.alternate, env, ctx);

      case 'CallExpr': {
        const callee = expr.callee;
        const argExprs = expr.args;
        const n = argExprs.length;
        const intrinsic = instanceIntrinsics[callee];
        if (intrinsic) {
          if (n === 0) return intrinsic();
          if (n === 1) return intrinsic(evalExprSync(argExprs[0], env, ctx));
          if (n === 2) {
            return intrinsic(
              evalExprSync(argExprs[0], env, ctx),
              evalExprSync(argExprs[1], env, ctx)
            );
          }
          if (n === 3) {
            return intrinsic(
              evalExprSync(argExprs[0], env, ctx),
              evalExprSync(argExprs[1], env, ctx),
              evalExprSync(argExprs[2], env, ctx)
            );
          }
          const vals = new Array(n);
          for (let i = 0; i < n; i += 1) vals[i] = evalExprSync(argExprs[i], env, ctx);
          return intrinsic(...vals);
        }
        const fn = fnMap.get(callee);
        if (!fn) {
          throw new ReferenceError(`UNKNOWN_FUNCTION: '${callee}'`);
        }
        const vals = new Array(n);
        for (let i = 0; i < n; i += 1) vals[i] = evalExprSync(argExprs[i], env, ctx);
        return callFnSync(fn, vals, ctx);
      }

      case 'ObjectExpr': {
        const obj = {};
        const props = expr.properties;
        for (let i = 0; i < props.length; i += 1) {
          const p = props[i];
          obj[p.key] = evalExprSync(p.value, env, ctx);
        }
        return obj;
      }

      case 'ArrayExpr': {
        const els = expr.elements;
        const arr = new Array(els.length);
        for (let i = 0; i < els.length; i += 1) {
          arr[i] = evalExprSync(els[i], env, ctx);
        }
        return arr;
      }

      case 'MemberExpr':
        return getMember(evalExprSync(expr.object, env, ctx), expr.property);

      case 'IndexExpr':
        return getIndex(
          evalExprSync(expr.object, env, ctx),
          evalExprSync(expr.index, env, ctx)
        );

      case 'PerformExpr':
        throw new Error(`Internal error: PerformExpr '${expr.effect}' reached sync path`);

      default:
        throw new Error(`Unknown expression kind '${expr.kind}'`);
    }
  }

  function execStmtSync(stmt, env, ctx) {
    tick(ctx);
    switch (stmt.kind) {
      case 'LetStmt':
        env.vars[stmt.name] = evalExprSync(stmt.init, env, ctx);
        return null;

      case 'AssignStmt': {
        const target = stmt.target;
        const val = evalExprSync(stmt.value, env, ctx);
        if (target.kind === 'Identifier') {
          envSet(env, target.name, val);
        } else if (target.kind === 'MemberExpr') {
          const obj = evalExprSync(target.object, env, ctx);
          setMember(obj, target.property, val);
        } else if (target.kind === 'IndexExpr') {
          const obj = evalExprSync(target.object, env, ctx);
          const idx = evalExprSync(target.index, env, ctx);
          setIndex(obj, idx, val);
        } else {
          throw new Error(`Invalid assignment target '${target.kind}'`);
        }
        return null;
      }

      case 'IfStmt': {
        if (isTruthy(evalExprSync(stmt.test, env, ctx))) {
          return execBlockSync(stmt.consequent, env, ctx);
        }
        if (stmt.alternate !== null) {
          return execBlockSync(stmt.alternate, env, ctx);
        }
        return null;
      }

      case 'WhileStmt': {
        while (true) {
          tick(ctx);
          if (!isTruthy(evalExprSync(stmt.test, env, ctx))) {
            return null;
          }
          const sig = execBlockSync(stmt.body, env, ctx);
          if (sig !== null) return sig;
        }
      }

      case 'ReturnStmt':
        return makeReturn(evalExprSync(stmt.argument, env, ctx));

      case 'ExprStmt':
        evalExprSync(stmt.expression, env, ctx);
        return null;

      default:
        throw new Error(`Unknown statement kind '${stmt.kind}'`);
    }
  }

  function execBlockSync(stmts, parentEnv, ctx) {
    const blockEnv = { vars: Object.create(null), parent: parentEnv };
    for (let i = 0; i < stmts.length; i += 1) {
      const sig = execStmtSync(stmts[i], blockEnv, ctx);
      if (sig !== null) return sig;
    }
    return null;
  }

  function callFnSync(fn, argVals, ctx) {
    ctx.callDepth += 1;
    if (ctx.callDepth > ctx.maxCallDepth) {
      ctx.callDepth -= 1;
      const err = new Error(
        `KERNEL_CALL_DEPTH_EXCEEDED: call depth exceeded maxCallDepth (${ctx.maxCallDepth})`
      );
      err.code = 'KERNEL_CALL_DEPTH_EXCEEDED';
      throw err;
    }
    tick(ctx);
    const fnEnv = { vars: Object.create(null), parent: stateEnv };
    const params = fn.params;
    for (let i = 0; i < params.length; i += 1) {
      fnEnv.vars[params[i]] = i < argVals.length && argVals[i] !== undefined ? argVals[i] : null;
    }
    try {
      const sig = execBlockSync(fn.body, fnEnv, ctx);
      return isReturn(sig) ? sig.value : null;
    } finally {
      ctx.callDepth -= 1;
    }
  }

  // --- Async path (only invoked for subtrees that may perform effects) ---
  async function evalExprAsync(expr, env, ctx) {
    if (!asyncNodes.has(expr)) {
      return evalExprSync(expr, env, ctx);
    }

    switch (expr.kind) {
      case 'UnaryExpr':
        return evalUnaryOp(expr.op, await evalExprAsync(expr.argument, env, ctx));

      case 'BinaryExpr': {
        const op = expr.op;
        if (op === '&&') {
          const l = await evalExprAsync(expr.left, env, ctx);
          return isTruthy(l) ? await evalExprAsync(expr.right, env, ctx) : l;
        }
        if (op === '||') {
          const l = await evalExprAsync(expr.left, env, ctx);
          return isTruthy(l) ? l : await evalExprAsync(expr.right, env, ctx);
        }
        const l = await evalExprAsync(expr.left, env, ctx);
        const r = await evalExprAsync(expr.right, env, ctx);
        return evalBinaryOp(op, l, r);
      }

      case 'ConditionalExpr':
        return isTruthy(await evalExprAsync(expr.test, env, ctx))
          ? await evalExprAsync(expr.consequent, env, ctx)
          : await evalExprAsync(expr.alternate, env, ctx);

      case 'CallExpr': {
        const callee = expr.callee;
        const argExprs = expr.args;
        const vals = new Array(argExprs.length);
        for (let i = 0; i < argExprs.length; i += 1) {
          vals[i] = await evalExprAsync(argExprs[i], env, ctx);
        }
        const intrinsic = instanceIntrinsics[callee];
        if (intrinsic) {
          return intrinsic(...vals);
        }
        const fn = fnMap.get(callee);
        if (!fn) {
          throw new ReferenceError(`UNKNOWN_FUNCTION: '${callee}'`);
        }
        if (asyncFns.has(callee)) {
          return await callFnAsync(fn, vals, ctx);
        }
        return callFnSync(fn, vals, ctx);
      }

      case 'PerformExpr': {
        const effectName = expr.effect;
        if (ctx.currentFn && !(ctx.currentFn.declaredEffects || []).includes(effectName)) {
          const err = new Error(
            `UNDECLARED_EFFECT_IN_FN: function '${ctx.currentFn.name}' attempted undeclared effect '${effectName}'`
          );
          err.code = 'UNDECLARED_EFFECT_IN_FN';
          throw err;
        }
        const argVal = await evalExprAsync(expr.args, env, ctx);
        if (typeof ctx.effectHandler !== 'function') {
          const err = new Error(
            `NO_EFFECT_HANDLER: cannot perform effect '${effectName}' without an effectHandler`
          );
          err.code = 'NO_EFFECT_HANDLER';
          throw err;
        }
        const res = await ctx.effectHandler(effectName, argVal);
        return res === undefined ? null : res;
      }

      case 'ObjectExpr': {
        const obj = {};
        for (const p of expr.properties) {
          obj[p.key] = await evalExprAsync(p.value, env, ctx);
        }
        return obj;
      }

      case 'ArrayExpr': {
        const arr = new Array(expr.elements.length);
        for (let i = 0; i < expr.elements.length; i += 1) {
          arr[i] = await evalExprAsync(expr.elements[i], env, ctx);
        }
        return arr;
      }

      case 'MemberExpr':
        return getMember(await evalExprAsync(expr.object, env, ctx), expr.property);

      case 'IndexExpr': {
        const obj = await evalExprAsync(expr.object, env, ctx);
        const idx = await evalExprAsync(expr.index, env, ctx);
        return getIndex(obj, idx);
      }

      default:
        return evalExprSync(expr, env, ctx);
    }
  }

  async function execStmtAsync(stmt, env, ctx) {
    if (!asyncNodes.has(stmt)) {
      return execStmtSync(stmt, env, ctx);
    }

    tick(ctx);
    switch (stmt.kind) {
      case 'LetStmt':
        env.vars[stmt.name] = await evalExprAsync(stmt.init, env, ctx);
        return null;

      case 'AssignStmt': {
        const target = stmt.target;
        if (target.kind === 'Identifier') {
          const val = await evalExprAsync(stmt.value, env, ctx);
          envSet(env, target.name, val);
        } else if (target.kind === 'MemberExpr') {
          const obj = await evalExprAsync(target.object, env, ctx);
          const val = await evalExprAsync(stmt.value, env, ctx);
          setMember(obj, target.property, val);
        } else if (target.kind === 'IndexExpr') {
          const obj = await evalExprAsync(target.object, env, ctx);
          const idx = await evalExprAsync(target.index, env, ctx);
          const val = await evalExprAsync(stmt.value, env, ctx);
          setIndex(obj, idx, val);
        } else {
          throw new Error(`Invalid assignment target '${target.kind}'`);
        }
        return null;
      }

      case 'IfStmt': {
        if (isTruthy(await evalExprAsync(stmt.test, env, ctx))) {
          return await execBlockAsync(stmt.consequent, env, ctx);
        }
        if (stmt.alternate !== null) {
          return await execBlockAsync(stmt.alternate, env, ctx);
        }
        return null;
      }

      case 'WhileStmt': {
        while (true) {
          tick(ctx);
          if (!isTruthy(await evalExprAsync(stmt.test, env, ctx))) {
            return null;
          }
          const sig = await execBlockAsync(stmt.body, env, ctx);
          if (sig !== null) return sig;
        }
      }

      case 'ReturnStmt':
        return makeReturn(await evalExprAsync(stmt.argument, env, ctx));

      case 'ExprStmt':
        await evalExprAsync(stmt.expression, env, ctx);
        return null;

      default:
        throw new Error(`Unknown statement kind '${stmt.kind}'`);
    }
  }

  async function execBlockAsync(stmts, parentEnv, ctx) {
    const blockEnv = { vars: Object.create(null), parent: parentEnv };
    for (let i = 0; i < stmts.length; i += 1) {
      const s = stmts[i];
      const sig = asyncNodes.has(s)
        ? await execStmtAsync(s, blockEnv, ctx)
        : execStmtSync(s, blockEnv, ctx);
      if (sig !== null) return sig;
    }
    return null;
  }

  async function callFnAsync(fn, argVals, ctx) {
    ctx.callDepth += 1;
    if (ctx.callDepth > ctx.maxCallDepth) {
      ctx.callDepth -= 1;
      const err = new Error(
        `KERNEL_CALL_DEPTH_EXCEEDED: call depth exceeded maxCallDepth (${ctx.maxCallDepth})`
      );
      err.code = 'KERNEL_CALL_DEPTH_EXCEEDED';
      throw err;
    }
    tick(ctx);
    const prevFn = ctx.currentFn;
    ctx.currentFn = fn;
    const fnEnv = { vars: Object.create(null), parent: stateEnv };
    const params = fn.params;
    for (let i = 0; i < params.length; i += 1) {
      fnEnv.vars[params[i]] = i < argVals.length && argVals[i] !== undefined ? argVals[i] : null;
    }
    try {
      const sig = await execBlockAsync(fn.body, fnEnv, ctx);
      return isReturn(sig) ? sig.value : null;
    } finally {
      ctx.currentFn = prevFn;
      ctx.callDepth -= 1;
    }
  }

  function initState() {
    memory.fill(0);
    const freshEnv = { vars: Object.create(null), parent: null };
    const initCtx = {
      steps: 0,
      maxSteps,
      callDepth: 0,
      maxCallDepth,
      effectHandler: null,
      currentFn: null,
    };
    stateEnv = freshEnv;
    for (const sd of programIr.stateDecls || []) {
      freshEnv.vars[sd.name] = evalExprSync(sd.init, freshEnv, initCtx);
    }
  }

  // Initialize state immediately upon instance creation
  initState();

  function ping() {
    return {
      ok: true,
      protocol: programIr.protocol || ISLX_STDIO_PROTOCOL,
      domain: programIr.domain || 'Unknown',
      language: 'islx-kernel',
    };
  }

  async function reset(params = {}, effectHandler = null) {
    initState();
    const resetFn = exportedFns.get('reset');
    if (resetFn) {
      return await invokeExported(resetFn, params, effectHandler);
    }
    return { ok: true };
  }

  function resolveExportedArgs(fn, params) {
    const count = fn.params.length;
    if (count === 0) return [];
    if (count === 1) {
      if (
        params !== null &&
        typeof params === 'object' &&
        !Array.isArray(params) &&
        !(params instanceof IslxBytes) &&
        fn.params[0] !== 'params' &&
        Object.prototype.hasOwnProperty.call(params, fn.params[0])
      ) {
        return [params[fn.params[0]]];
      }
      return [params === undefined ? {} : params];
    }
    if (Array.isArray(params)) {
      return params.slice(0, count);
    }
    if (params !== null && typeof params === 'object') {
      return fn.params.map((p) =>
        Object.prototype.hasOwnProperty.call(params, p) ? params[p] : null
      );
    }
    return [params];
  }

  async function invokeExportedWithArgs(fn, argList, effectHandler) {
    const ctx = {
      steps: 0,
      maxSteps,
      callDepth: 0,
      maxCallDepth,
      effectHandler: effectHandler || null,
      currentFn: fn,
    };
    if (asyncFns.has(fn.name)) {
      return await callFnAsync(fn, argList, ctx);
    }
    return callFnSync(fn, argList, ctx);
  }

  async function invokeExported(fn, params, effectHandler) {
    return await invokeExportedWithArgs(fn, resolveExportedArgs(fn, params), effectHandler);
  }

  async function call(method, params = {}, effectHandler = null) {
    if (method === 'ping') {
      return ping();
    }
    if (method === 'reset') {
      return await reset(params, effectHandler);
    }
    const fn = exportedFns.get(method);
    if (!fn) {
      const err = new Error(`UNKNOWN_METHOD: exported method '${method}' not found in domain '${programIr.domain}'`);
      err.code = 'UNKNOWN_METHOD';
      throw err;
    }
    return await invokeExported(fn, params, effectHandler);
  }

  async function callArgs(method, argsArray = [], effectHandler = null) {
    if (method === 'ping') {
      return ping();
    }
    if (method === 'reset') {
      return await reset(argsArray[0] ?? {}, effectHandler);
    }
    const fn = exportedFns.get(method);
    if (!fn) {
      const err = new Error(`UNKNOWN_METHOD: exported method '${method}' not found in domain '${programIr.domain}'`);
      err.code = 'UNKNOWN_METHOD';
      throw err;
    }
    return await invokeExportedWithArgs(fn, Array.isArray(argsArray) ? argsArray : [argsArray], effectHandler);
  }

  return {
    call,
    callArgs,
    reset,
    ping,
    memory,
    programIr,
  };
}
