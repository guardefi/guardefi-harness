// Recursive-descent parser for Executable ISLX `implementation { ... }` blocks -> ProgramIR.
import { tokenize } from './lexer.mjs';
import { ISLX_STDIO_PROTOCOL } from './ir.mjs';

const COMPOUND_ASSIGN_OPS = {
  '+=': '+',
  '-=': '-',
  '*=': '*',
  '/=': '/',
  '%=': '%',
  '&=': '&',
  '|=': '|',
  '^=': '^',
};

function isPureNullishLhs(expr) {
  if (!expr) return false;
  switch (expr.kind) {
    case 'Identifier':
    case 'Literal':
      return true;
    case 'MemberExpr':
      return isPureNullishLhs(expr.object);
    case 'IndexExpr':
      return isPureNullishLhs(expr.object) && isPureNullishLhs(expr.index);
    default:
      return false;
  }
}

function deepCloneAst(node) {
  return JSON.parse(JSON.stringify(node));
}

function makeSyntaxError(tok, message) {
  const err = new SyntaxError(`${message} (at ${tok.line}:${tok.col}, got ${tok.type} '${tok.value}')`);
  err.code = 'PARSE_ERROR';
  err.line = tok.line;
  err.col = tok.col;
  return err;
}

class Parser {
  constructor(tokens, { domain = 'Unknown' } = {}) {
    this.tokens = tokens;
    this.pos = 0;
    this.domain = domain;
  }

  peek(offset = 0) {
    const idx = this.pos + offset;
    return idx < this.tokens.length ? this.tokens[idx] : this.tokens[this.tokens.length - 1];
  }

  next() {
    const tok = this.peek(0);
    if (this.pos < this.tokens.length - 1) this.pos += 1;
    return tok;
  }

  is(type, value = undefined) {
    const tok = this.peek(0);
    if (tok.type !== type) return false;
    return value === undefined || tok.value === value;
  }

  match(type, value = undefined) {
    if (this.is(type, value)) {
      return this.next();
    }
    return null;
  }

  expect(type, value = undefined, msg = null) {
    const tok = this.peek(0);
    if (tok.type === type && (value === undefined || tok.value === value)) {
      return this.next();
    }
    const expected = value !== undefined ? `'${value}'` : type;
    throw makeSyntaxError(tok, msg || `Expected ${expected}`);
  }

  expectIdentOrKeywordName() {
    const tok = this.peek(0);
    if (tok.type === 'IDENT' || tok.type === 'KEYWORD') {
      return this.next().value;
    }
    throw makeSyntaxError(tok, 'Expected identifier or property name');
  }

  parseProgram() {
    // Allow optional outer `implementation { ... }` wrapper if caller passed it directly
    let wrapped = false;
    if (this.is('IDENT', 'implementation') && this.peek(1).type === 'PUNCT' && this.peek(1).value === '{') {
      this.next();
      this.next();
      wrapped = true;
    }

    const imports = [];
    const stateDecls = [];
    const functions = [];

    while (!this.is('EOF') && !(wrapped && this.is('PUNCT', '}'))) {
      if (this.is('PUNCT', ';')) {
        this.next();
        continue;
      }
      if (this.is('IDENT', 'use')) {
        imports.push(this.parseUseCapabilityDecl());
      } else if (this.is('KEYWORD', 'state')) {
        stateDecls.push(this.parseStateDecl());
      } else if (this.is('KEYWORD', 'export') || this.is('KEYWORD', 'fn')) {
        functions.push(this.parseFnDecl());
      } else {
        throw makeSyntaxError(
          this.peek(),
          "Expected 'use capability', 'state', 'export fn', or 'fn' declaration"
        );
      }
    }

    if (wrapped) {
      this.expect('PUNCT', '}');
    }
    this.expect('EOF', undefined, 'Unexpected trailing tokens');

    const program = {
      kind: 'Program',
      domain: this.domain,
      protocol: ISLX_STDIO_PROTOCOL,
      stateDecls,
      functions,
    };
    if (imports.length > 0) {
      program.imports = imports;
    }
    return program;
  }

  parseUseCapabilityDecl() {
    this.expect('IDENT', 'use', "Expected 'use'");
    this.expect('IDENT', 'capability', "Expected 'capability' after 'use'");
    const capId = this.expect('STRING', undefined, 'Expected capability id string').value;
    this.expect('IDENT', 'as', "Expected 'as' after capability id");
    const alias = this.expect('IDENT', undefined, 'Expected capability alias identifier').value;
    this.expect('PUNCT', ';');
    return { capId, alias };
  }

  parseStateDecl() {
    this.expect('KEYWORD', 'state');
    const name = this.expect('IDENT', undefined, 'Expected state variable name').value;
    this.expect('PUNCT', '=');
    const init = this.parseExpr();
    this.expect('PUNCT', ';');
    return { name, init };
  }

  parseFnDecl() {
    const exported = Boolean(this.match('KEYWORD', 'export'));
    this.expect('KEYWORD', 'fn');
    const name = this.expect('IDENT', undefined, 'Expected function name').value;
    this.expect('PUNCT', '(');
    const params = [];
    if (!this.is('PUNCT', ')')) {
      params.push(this.expect('IDENT', undefined, 'Expected parameter name').value);
      while (this.match('PUNCT', ',')) {
        if (this.is('PUNCT', ')')) break;
        params.push(this.expect('IDENT', undefined, 'Expected parameter name').value);
      }
    }
    this.expect('PUNCT', ')');

    const declaredEffects = [];
    if (this.match('KEYWORD', 'effects')) {
      this.expect('PUNCT', '{');
      if (!this.is('PUNCT', '}')) {
        declaredEffects.push(this.expectIdentOrKeywordName());
        while (this.match('PUNCT', ',')) {
          if (this.is('PUNCT', '}')) break;
          declaredEffects.push(this.expectIdentOrKeywordName());
        }
      }
      this.expect('PUNCT', '}');
    }

    const body = this.parseBlock();
    return {
      kind: 'FnDecl',
      name,
      exported,
      params,
      declaredEffects,
      body,
    };
  }

  parseBlock() {
    this.expect('PUNCT', '{');
    const stmts = [];
    while (!this.is('PUNCT', '}') && !this.is('EOF')) {
      if (this.is('PUNCT', ';')) {
        this.next();
        continue;
      }
      stmts.push(this.parseStmt());
    }
    this.expect('PUNCT', '}');
    return stmts;
  }

  parseStmt() {
    if (this.is('KEYWORD', 'let') || this.is('KEYWORD', 'const')) {
      return this.parseLetStmt();
    }
    if (this.is('KEYWORD', 'if')) {
      return this.parseIfStmt();
    }
    if (this.is('KEYWORD', 'while')) {
      return this.parseWhileStmt();
    }
    if (this.is('KEYWORD', 'return')) {
      return this.parseReturnStmt();
    }

    const expr = this.parseExpr();

    // Assignment or compound assignment
    if (this.is('PUNCT', '=')) {
      this.next();
      const value = this.parseExpr();
      this.expect('PUNCT', ';');
      return { kind: 'AssignStmt', target: expr, value };
    }

    const tok = this.peek();
    if (tok.type === 'PUNCT' && Object.prototype.hasOwnProperty.call(COMPOUND_ASSIGN_OPS, tok.value)) {
      const binOp = COMPOUND_ASSIGN_OPS[tok.value];
      this.next();
      const rhs = this.parseExpr();
      this.expect('PUNCT', ';');
      return {
        kind: 'AssignStmt',
        target: expr,
        value: {
          kind: 'BinaryExpr',
          op: binOp,
          left: deepCloneAst(expr),
          right: rhs,
        },
      };
    }

    this.expect('PUNCT', ';');
    return { kind: 'ExprStmt', expression: expr };
  }

  parseLetStmt() {
    const kw = this.next().value;
    let mutable = false;
    if (kw === 'let' && this.match('KEYWORD', 'mut')) {
      mutable = true;
    }
    const name = this.expect('IDENT', undefined, 'Expected variable name').value;
    this.expect('PUNCT', '=');
    const init = this.parseExpr();
    this.expect('PUNCT', ';');
    return { kind: 'LetStmt', name, mutable, init };
  }

  parseIfStmt() {
    this.expect('KEYWORD', 'if');
    this.expect('PUNCT', '(');
    const test = this.parseExpr();
    this.expect('PUNCT', ')');
    const consequent = this.parseBlock();
    let alternate = null;
    if (this.match('KEYWORD', 'else')) {
      if (this.is('KEYWORD', 'if')) {
        alternate = [this.parseIfStmt()];
      } else {
        alternate = this.parseBlock();
      }
    }
    return { kind: 'IfStmt', test, consequent, alternate };
  }

  parseWhileStmt() {
    this.expect('KEYWORD', 'while');
    this.expect('PUNCT', '(');
    const test = this.parseExpr();
    this.expect('PUNCT', ')');
    const body = this.parseBlock();
    return { kind: 'WhileStmt', test, body };
  }

  parseReturnStmt() {
    this.expect('KEYWORD', 'return');
    if (this.match('PUNCT', ';')) {
      return {
        kind: 'ReturnStmt',
        argument: { kind: 'Literal', value: null, literalType: 'null' },
      };
    }
    const argument = this.parseExpr();
    this.expect('PUNCT', ';');
    return { kind: 'ReturnStmt', argument };
  }

  // Expression precedence (lowest -> highest):
  // 1. Ternary: cond ? a : b
  // 2. Nullish coalescing: a ?? b (desugared to ConditionalExpr(a !== null, a, b))
  // 3. Logical OR: ||
  // 4. Logical AND: &&
  // 5. Bitwise OR: |
  // 6. Bitwise XOR: ^
  // 7. Bitwise AND: &
  // 8. Equality: ===, ==, !==, !=
  // 9. Relational: <, <=, >, >=
  // 10. Shift: <<, >>, >>>
  // 11. Additive: +, -
  // 12. Multiplicative: *, /, %
  // 13. Unary: !, -, ~, perform effect(args)
  // 14. Postfix: a.b, a[i], f(args)
  // 15. Primary: literals, ident, (expr), [arr], {obj}

  parseExpr() {
    return this.parseTernary();
  }

  parseTernary() {
    const test = this.parseNullish();
    if (this.match('PUNCT', '?')) {
      const consequent = this.parseExpr();
      this.expect('PUNCT', ':');
      const alternate = this.parseExpr();
      return { kind: 'ConditionalExpr', test, consequent, alternate };
    }
    return test;
  }

  parseNullish() {
    let left = this.parseLogicalOr();
    while (this.match('PUNCT', '??')) {
      const right = this.parseLogicalOr();
      if (!isPureNullishLhs(left)) {
        throw makeSyntaxError(
          this.peek(),
          'Nullish coalescing (??) left-hand side must be a pure identifier, member, or index expression'
        );
      }
      left = {
        kind: 'ConditionalExpr',
        test: {
          kind: 'BinaryExpr',
          op: '!==',
          left: deepCloneAst(left),
          right: { kind: 'Literal', value: null, literalType: 'null' },
        },
        consequent: left,
        alternate: right,
      };
    }
    return left;
  }

  parseLogicalOr() {
    let left = this.parseLogicalAnd();
    while (this.match('PUNCT', '||')) {
      const right = this.parseLogicalAnd();
      left = { kind: 'BinaryExpr', op: '||', left, right };
    }
    return left;
  }

  parseLogicalAnd() {
    let left = this.parseBitOr();
    while (this.match('PUNCT', '&&')) {
      const right = this.parseBitOr();
      left = { kind: 'BinaryExpr', op: '&&', left, right };
    }
    return left;
  }

  parseBitOr() {
    let left = this.parseBitXor();
    while (this.match('PUNCT', '|')) {
      const right = this.parseBitXor();
      left = { kind: 'BinaryExpr', op: '|', left, right };
    }
    return left;
  }

  parseBitXor() {
    let left = this.parseBitAnd();
    while (this.match('PUNCT', '^')) {
      const right = this.parseBitAnd();
      left = { kind: 'BinaryExpr', op: '^', left, right };
    }
    return left;
  }

  parseBitAnd() {
    let left = this.parseEquality();
    while (this.match('PUNCT', '&')) {
      const right = this.parseEquality();
      left = { kind: 'BinaryExpr', op: '&', left, right };
    }
    return left;
  }

  parseEquality() {
    let left = this.parseRelational();
    while (
      this.is('PUNCT', '===') ||
      this.is('PUNCT', '==') ||
      this.is('PUNCT', '!==') ||
      this.is('PUNCT', '!=')
    ) {
      const op = this.next().value;
      const right = this.parseRelational();
      left = { kind: 'BinaryExpr', op, left, right };
    }
    return left;
  }

  parseRelational() {
    let left = this.parseShift();
    while (
      this.is('PUNCT', '<') ||
      this.is('PUNCT', '<=') ||
      this.is('PUNCT', '>') ||
      this.is('PUNCT', '>=')
    ) {
      const op = this.next().value;
      const right = this.parseShift();
      left = { kind: 'BinaryExpr', op, left, right };
    }
    return left;
  }

  parseShift() {
    let left = this.parseAdditive();
    while (
      this.is('PUNCT', '<<') ||
      this.is('PUNCT', '>>') ||
      this.is('PUNCT', '>>>')
    ) {
      const op = this.next().value;
      const right = this.parseAdditive();
      left = { kind: 'BinaryExpr', op, left, right };
    }
    return left;
  }

  parseAdditive() {
    let left = this.parseMultiplicative();
    while (this.is('PUNCT', '+') || this.is('PUNCT', '-')) {
      const op = this.next().value;
      const right = this.parseMultiplicative();
      left = { kind: 'BinaryExpr', op, left, right };
    }
    return left;
  }

  parseMultiplicative() {
    let left = this.parseUnary();
    while (this.is('PUNCT', '*') || this.is('PUNCT', '/') || this.is('PUNCT', '%')) {
      const op = this.next().value;
      const right = this.parseUnary();
      left = { kind: 'BinaryExpr', op, left, right };
    }
    return left;
  }

  parseUnary() {
    if (this.is('KEYWORD', 'perform')) {
      this.next();
      const effect = this.expectIdentOrKeywordName();
      this.expect('PUNCT', '(');
      let args;
      if (this.is('PUNCT', ')')) {
        args = { kind: 'ObjectExpr', properties: [] };
      } else {
        args = this.parseExpr();
      }
      this.expect('PUNCT', ')');
      return { kind: 'PerformExpr', effect, args };
    }

    if (this.is('PUNCT', '!') || this.is('PUNCT', '-') || this.is('PUNCT', '~')) {
      const op = this.next().value;
      const argument = this.parseUnary();
      // Constant-fold negative integer/bigint literals cleanly (important for -9223372036854775808n!)
      if (op === '-' && argument.kind === 'Literal') {
        if (argument.literalType === 'int') {
          return { kind: 'Literal', value: -argument.value, literalType: 'int' };
        }
        if (argument.literalType === 'bigint') {
          const neg = -BigInt(argument.value);
          return { kind: 'Literal', value: neg.toString(10), literalType: 'bigint' };
        }
      }
      return { kind: 'UnaryExpr', op, argument };
    }

    return this.parsePostfix();
  }

  parsePostfix() {
    let expr = this.parsePrimary();
    while (true) {
      if (this.match('PUNCT', '.')) {
        const property = this.expectIdentOrKeywordName();
        expr = { kind: 'MemberExpr', object: expr, property };
      } else if (this.match('PUNCT', '[')) {
        const index = this.parseExpr();
        this.expect('PUNCT', ']');
        expr = { kind: 'IndexExpr', object: expr, index };
      } else if (this.match('PUNCT', '(')) {
        let calleeName;
        if (expr.kind === 'Identifier') {
          calleeName = expr.name;
        } else if (expr.kind === 'MemberExpr' && expr.object.kind === 'Identifier') {
          calleeName = `${expr.object.name}.${expr.property}`;
        } else {
          throw makeSyntaxError(
            this.peek(),
            'Only direct function/intrinsic or capability alias.fn() calls are supported in ISLX'
          );
        }
        const args = [];
        if (!this.is('PUNCT', ')')) {
          args.push(this.parseExpr());
          while (this.match('PUNCT', ',')) {
            if (this.is('PUNCT', ')')) break;
            args.push(this.parseExpr());
          }
        }
        this.expect('PUNCT', ')');
        expr = { kind: 'CallExpr', callee: calleeName, args };
      } else {
        break;
      }
    }
    return expr;
  }

  parsePrimary() {
    const tok = this.peek();

    if (tok.type === 'INT') {
      this.next();
      return { kind: 'Literal', value: tok.value, literalType: 'int' };
    }
    if (tok.type === 'BIGINT') {
      this.next();
      return { kind: 'Literal', value: tok.value, literalType: 'bigint' };
    }
    if (tok.type === 'STRING') {
      this.next();
      return { kind: 'Literal', value: tok.value, literalType: 'string' };
    }
    if (tok.type === 'KEYWORD' && tok.value === 'true') {
      this.next();
      return { kind: 'Literal', value: true, literalType: 'bool' };
    }
    if (tok.type === 'KEYWORD' && tok.value === 'false') {
      this.next();
      return { kind: 'Literal', value: false, literalType: 'bool' };
    }
    if (tok.type === 'KEYWORD' && tok.value === 'null') {
      this.next();
      return { kind: 'Literal', value: null, literalType: 'null' };
    }
    if (tok.type === 'IDENT') {
      this.next();
      return { kind: 'Identifier', name: tok.value };
    }
    if (this.match('PUNCT', '(')) {
      const inner = this.parseExpr();
      this.expect('PUNCT', ')');
      return inner;
    }
    if (this.match('PUNCT', '[')) {
      const elements = [];
      if (!this.is('PUNCT', ']')) {
        elements.push(this.parseExpr());
        while (this.match('PUNCT', ',')) {
          if (this.is('PUNCT', ']')) break;
          elements.push(this.parseExpr());
        }
      }
      this.expect('PUNCT', ']');
      return { kind: 'ArrayExpr', elements };
    }
    if (this.match('PUNCT', '{')) {
      const properties = [];
      if (!this.is('PUNCT', '}')) {
        properties.push(this.parseObjectProp());
        while (this.match('PUNCT', ',')) {
          if (this.is('PUNCT', '}')) break;
          properties.push(this.parseObjectProp());
        }
      }
      this.expect('PUNCT', '}');
      return { kind: 'ObjectExpr', properties };
    }

    throw makeSyntaxError(tok, 'Unexpected token in expression');
  }

  parseObjectProp() {
    const tok = this.peek();
    let key;
    let canShorthand = false;
    if (tok.type === 'STRING') {
      key = this.next().value;
    } else if (tok.type === 'IDENT') {
      key = this.next().value;
      canShorthand = true;
    } else if (tok.type === 'KEYWORD') {
      key = this.next().value;
    } else {
      throw makeSyntaxError(tok, 'Expected object property key');
    }

    if (this.match('PUNCT', ':')) {
      const value = this.parseExpr();
      return { key, value };
    }

    if (canShorthand) {
      return { key, value: { kind: 'Identifier', name: key } };
    }

    throw makeSyntaxError(this.peek(), "Expected ':' after object property key");
  }
}

export function parseImplementation(source, { domain = 'Unknown' } = {}) {
  const tokens = tokenize(source);
  const parser = new Parser(tokens, { domain });
  return parser.parseProgram();
}
