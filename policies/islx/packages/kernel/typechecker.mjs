// Static Well-Formedness, Mutability & Transitive Algebraic Effect Checker for ISLX ProgramIR.
import { INTRINSIC_ARITY } from './intrinsics.mjs';

const VALID_UNARY_OPS = new Set(['!', '-', '~']);
const VALID_BINARY_OPS = new Set([
  '+',
  '-',
  '*',
  '/',
  '%',
  '===',
  '==',
  '!==',
  '!=',
  '<',
  '<=',
  '>',
  '>=',
  '&&',
  '||',
  '&',
  '|',
  '^',
  '<<',
  '>>',
  '>>>',
]);

/**
 * Statically validates a ProgramIR:
 * - Duplicate state/function/parameter names & intrinsic shadowing
 * - Variable scoping & immutability enforcement (`IMMUTABLE_ASSIGNMENT`)
 * - Valid call targets & arity for user functions and built-in intrinsics
 * - Transitive algebraic effect checking (`UNDECLARED_EFFECT_IN_FN`):
 *   Every `PerformExpr(E)` in `fn F`, and every effect `E` declared/performed by any
 *   transitively called `fn G`, MUST be declared in `F.declaredEffects` AND in
 *   `declaredEffects` (the domain's allowed effects) when provided.
 */
export function typecheckProgramIr(programIr, { declaredEffects = null } = {}) {
  const errors = [];
  const addError = (code, message, extra = {}) => {
    errors.push({ code, message, ...extra });
  };

  const domainEffects = declaredEffects !== null && declaredEffects !== undefined
    ? new Set([...declaredEffects].map(String))
    : null;

  // 0. Collect declared capability import aliases
  const importAliases = new Set();
  for (const imp of programIr.imports || []) {
    if (importAliases.has(imp.alias)) {
      addError('DUPLICATE_CAPABILITY_ALIAS', `Duplicate capability alias '${imp.alias}'`, {
        alias: imp.alias,
        capId: imp.capId,
      });
    } else {
      importAliases.add(imp.alias);
    }
  }

  // 1. Collect state declarations
  const stateNames = new Set();
  for (const sd of programIr.stateDecls || []) {
    if (stateNames.has(sd.name)) {
      addError('DUPLICATE_STATE', `Duplicate state declaration '${sd.name}'`, { state: sd.name });
    } else {
      stateNames.add(sd.name);
    }
  }

  // 2. Collect function signatures
  const fnMap = new Map();
  for (const fn of programIr.functions || []) {
    if (Object.prototype.hasOwnProperty.call(INTRINSIC_ARITY, fn.name)) {
      addError(
        'RESERVED_INTRINSIC_NAME',
        `Function '${fn.name}' conflicts with built-in intrinsic`,
        { function: fn.name }
      );
      continue;
    }
    if (fnMap.has(fn.name)) {
      addError('DUPLICATE_FUNCTION', `Duplicate function declaration '${fn.name}'`, {
        function: fn.name,
      });
      continue;
    }
    fnMap.set(fn.name, fn);
  }

  // Track direct effects & direct user-function calls per function for transitive effect checking
  const directEffects = new Map();
  const directCalls = new Map();

  // Helper: check expression inside a scope stack (array of Map<name, { mutable: boolean }>)
  function lookupVar(scopes, name) {
    for (let i = scopes.length - 1; i >= 0; i -= 1) {
      if (scopes[i].has(name)) return scopes[i].get(name);
    }
    return null;
  }

  function checkExpr(expr, scopes, context) {
    if (!expr || typeof expr !== 'object') {
      addError('INVALID_EXPR', 'Missing or malformed expression', context);
      return;
    }

    switch (expr.kind) {
      case 'Literal':
        return;

      case 'Identifier': {
        if (!lookupVar(scopes, expr.name)) {
          addError('UNDECLARED_IDENTIFIER', `Undeclared identifier '${expr.name}'`, {
            ...context,
            identifier: expr.name,
          });
        }
        return;
      }

      case 'UnaryExpr': {
        if (!VALID_UNARY_OPS.has(expr.op)) {
          addError('INVALID_OPERATOR', `Unsupported unary operator '${expr.op}'`, context);
        }
        checkExpr(expr.argument, scopes, context);
        return;
      }

      case 'BinaryExpr': {
        if (!VALID_BINARY_OPS.has(expr.op)) {
          addError('INVALID_OPERATOR', `Unsupported binary operator '${expr.op}'`, context);
        }
        checkExpr(expr.left, scopes, context);
        checkExpr(expr.right, scopes, context);
        return;
      }

      case 'ConditionalExpr': {
        checkExpr(expr.test, scopes, context);
        checkExpr(expr.consequent, scopes, context);
        checkExpr(expr.alternate, scopes, context);
        return;
      }

      case 'CallExpr': {
        const callee = expr.callee;
        const args = expr.args || [];
        if (Object.prototype.hasOwnProperty.call(INTRINSIC_ARITY, callee)) {
          const expected = INTRINSIC_ARITY[callee];
          if (args.length !== expected) {
            addError(
              'INVALID_ARITY',
              `Intrinsic '${callee}' expects ${expected} argument(s), got ${args.length}`,
              { ...context, callee, expected, actual: args.length }
            );
          }
        } else if (fnMap.has(callee)) {
          const targetFn = fnMap.get(callee);
          const expected = targetFn.params.length;
          if (args.length !== expected) {
            addError(
              'INVALID_ARITY',
              `Function '${callee}' expects ${expected} argument(s), got ${args.length}`,
              { ...context, callee, expected, actual: args.length }
            );
          }
          if (context.fnName) {
            directCalls.get(context.fnName).add(callee);
          } else {
            // State initializer calling user function: disallow if callee has effects
            if ((targetFn.declaredEffects || []).length > 0) {
              addError(
                'UNDECLARED_EFFECT_IN_FN',
                `State initializer '${context.state}' cannot call effectful function '${callee}'`,
                { ...context, callee }
              );
            }
          }
        } else if (callee.includes('.')) {
          const dotIdx = callee.indexOf('.');
          const alias = callee.slice(0, dotIdx);
          if (!importAliases.has(alias)) {
            addError(
              'UNKNOWN_FUNCTION',
              `Unknown capability alias '${alias}' in call '${callee}'`,
              { ...context, callee, alias }
            );
          }
        } else {
          addError('UNKNOWN_FUNCTION', `Unknown function or intrinsic '${callee}'`, {
            ...context,
            callee,
          });
        }
        for (const arg of args) {
          checkExpr(arg, scopes, context);
        }
        return;
      }

      case 'PerformExpr': {
        if (context.fnName) {
          directEffects.get(context.fnName).add(expr.effect);
        } else {
          addError(
            'UNDECLARED_EFFECT_IN_FN',
            `Effect '${expr.effect}' cannot be performed in state initializer '${context.state}'`,
            { ...context, effect: expr.effect }
          );
        }
        checkExpr(expr.args, scopes, context);
        return;
      }

      case 'ObjectExpr': {
        for (const prop of expr.properties || []) {
          checkExpr(prop.value, scopes, context);
        }
        return;
      }

      case 'ArrayExpr': {
        for (const el of expr.elements || []) {
          checkExpr(el, scopes, context);
        }
        return;
      }

      case 'MemberExpr': {
        checkExpr(expr.object, scopes, context);
        return;
      }

      case 'IndexExpr': {
        checkExpr(expr.object, scopes, context);
        checkExpr(expr.index, scopes, context);
        return;
      }

      default:
        addError('INVALID_EXPR', `Unknown expression kind '${expr.kind}'`, context);
    }
  }

  function checkBlock(stmts, scopes, context) {
    const blockScope = new Map();
    scopes.push(blockScope);
    for (const stmt of stmts || []) {
      checkStmt(stmt, scopes, context);
    }
    scopes.pop();
  }

  function checkStmt(stmt, scopes, context) {
    if (!stmt || typeof stmt !== 'object') {
      addError('INVALID_STMT', 'Missing or malformed statement', context);
      return;
    }

    switch (stmt.kind) {
      case 'LetStmt': {
        checkExpr(stmt.init, scopes, context);
        const currentScope = scopes[scopes.length - 1];
        currentScope.set(stmt.name, { mutable: Boolean(stmt.mutable) });
        return;
      }

      case 'AssignStmt': {
        const target = stmt.target;
        if (!target) {
          addError('INVALID_ASSIGN_TARGET', 'Missing assignment target', context);
        } else if (target.kind === 'Identifier') {
          const binding = lookupVar(scopes, target.name);
          if (!binding) {
            addError('UNDECLARED_IDENTIFIER', `Assignment to undeclared identifier '${target.name}'`, {
              ...context,
              identifier: target.name,
            });
          } else if (!binding.mutable) {
            addError(
              'IMMUTABLE_ASSIGNMENT',
              `Cannot assign to immutable binding '${target.name}' (declare with 'let mut')`,
              { ...context, identifier: target.name }
            );
          }
        } else if (target.kind === 'MemberExpr') {
          checkExpr(target.object, scopes, context);
        } else if (target.kind === 'IndexExpr') {
          checkExpr(target.object, scopes, context);
          checkExpr(target.index, scopes, context);
        } else {
          addError(
            'INVALID_ASSIGN_TARGET',
            `Invalid assignment target of kind '${target.kind}'`,
            context
          );
        }
        checkExpr(stmt.value, scopes, context);
        return;
      }

      case 'IfStmt': {
        checkExpr(stmt.test, scopes, context);
        checkBlock(stmt.consequent, scopes, context);
        if (stmt.alternate !== null && stmt.alternate !== undefined) {
          checkBlock(stmt.alternate, scopes, context);
        }
        return;
      }

      case 'WhileStmt': {
        checkExpr(stmt.test, scopes, context);
        checkBlock(stmt.body, scopes, context);
        return;
      }

      case 'ReturnStmt': {
        if (stmt.argument) {
          checkExpr(stmt.argument, scopes, context);
        }
        return;
      }

      case 'ExprStmt': {
        checkExpr(stmt.expression, scopes, context);
        return;
      }

      default:
        addError('INVALID_STMT', `Unknown statement kind '${stmt.kind}'`, context);
    }
  }

  // 3. Check state initializers (each state decl sees previously declared states)
  const stateScope = new Map();
  for (const sd of programIr.stateDecls || []) {
    checkExpr(sd.init, [stateScope], { state: sd.name });
    stateScope.set(sd.name, { mutable: true });
  }

  // 4. Check all function bodies
  for (const fn of programIr.functions || []) {
    directEffects.set(fn.name, new Set());
    directCalls.set(fn.name, new Set());

    const paramScope = new Map();
    for (const param of fn.params || []) {
      if (paramScope.has(param)) {
        addError('DUPLICATE_PARAM', `Duplicate parameter '${param}' in function '${fn.name}'`, {
          function: fn.name,
          param,
        });
      }
      paramScope.set(param, { mutable: false });
    }

    const scopes = [stateScope, paramScope];
    checkBlock(fn.body, scopes, { fnName: fn.name, function: fn.name });
  }

  // 5. Transitive Effect Checking (fixed-point propagation across call graph)
  const transitiveEffects = new Map();
  for (const fn of programIr.functions || []) {
    // Required effects of fn start with its direct performs
    const req = new Set(directEffects.get(fn.name) || []);
    transitiveEffects.set(fn.name, req);
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const fn of programIr.functions || []) {
      const req = transitiveEffects.get(fn.name);
      for (const calleeName of directCalls.get(fn.name) || []) {
        const calleeFn = fnMap.get(calleeName);
        if (!calleeFn) continue;
        // A caller must declare every effect declared by callee AND every effect performed transitively by callee
        for (const eff of calleeFn.declaredEffects || []) {
          if (!req.has(eff)) {
            req.add(eff);
            changed = true;
          }
        }
        for (const eff of transitiveEffects.get(calleeName) || []) {
          if (!req.has(eff)) {
            req.add(eff);
            changed = true;
          }
        }
      }
    }
  }

  // Verify each function's declaredEffects covers all transitive required effects,
  // and (if domainEffects is specified) every declared/required effect is permitted by the domain.
  for (const fn of programIr.functions || []) {
    const declaredSet = new Set(fn.declaredEffects || []);
    const reqSet = transitiveEffects.get(fn.name) || new Set();

    for (const eff of [...reqSet].sort()) {
      if (!declaredSet.has(eff)) {
        addError(
          'UNDECLARED_EFFECT_IN_FN',
          `Function '${fn.name}' requires effect '${eff}' (directly or via callee) but does not declare it in 'effects { ... }'`,
          { function: fn.name, effect: eff }
        );
      }
    }

    if (domainEffects !== null) {
      const allUsedOrDeclared = new Set([...declaredSet, ...reqSet]);
      for (const eff of [...allUsedOrDeclared].sort()) {
        if (!domainEffects.has(eff)) {
          addError(
            'UNDECLARED_EFFECT_IN_FN',
            `Function '${fn.name}' uses or declares effect '${eff}' which is not permitted by domain effects [${[...domainEffects].sort().join(', ')}]`,
            { function: fn.name, effect: eff }
          );
        }
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    transitiveEffects: Object.fromEntries(
      [...transitiveEffects.entries()].map(([k, v]) => [k, [...v].sort()])
    ),
  };
}
