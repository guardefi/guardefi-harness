var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// guardefi-isl-entry.ts
var guardefi_isl_entry_exports = {};
__export(guardefi_isl_entry_exports, {
  parse: () => parse
});
module.exports = __toCommonJS(guardefi_isl_entry_exports);

// packages/isl/parser/src/declared-owner-role.ts
var PRINCIPAL_ENTITY_NAMES = /* @__PURE__ */ new Set(["user", "account", "actor", "principal", "person", "identity"]);
var compact = (name) => name.replace(/_/g, "").toLowerCase();
function referencedEntity(field) {
  for (const annotation of field.annotations ?? []) {
    const raw = annotation.name;
    const name = typeof raw === "string" ? raw : raw?.name ?? "";
    if (name.toLowerCase() !== "references") continue;
    const value = annotation.value;
    const text = typeof value === "string" ? value : typeof value?.value === "string" ? value.value : typeof value?.name === "string" ? value.name : Array.isArray(value?.parts) ? value.parts.map((p) => p.name ?? "").filter(Boolean).join(".") : void 0;
    const entity = text?.trim().split(".")[0]?.trim();
    if (entity) return entity;
  }
  return void 0;
}
function hasOwnerColumn(entity) {
  const entityName = compact(entity.name.name);
  if (entityName === "user" || entityName === "users") return true;
  return (entity.fields ?? []).some((field) => {
    const name = compact(field.name.name);
    if (name === "owneruserid") return true;
    if (name !== "ownerid" && name !== "userid") return false;
    const target = referencedEntity(field);
    return target !== void 0 && PRINCIPAL_ENTITY_NAMES.has(target.toLowerCase());
  });
}
function resolveDeclaredOwnerRole(domain) {
  if (!domain) return;
  const ownerRole = (domain.roles?.roles ?? []).find((role) => role.name.name === "owner");
  if (!ownerRole) return;
  for (const entity of domain.entities ?? []) {
    const rules = entity.permissions?.rules ?? [];
    if (!rules.some((rule) => rule.allow.owner) || hasOwnerColumn(entity)) continue;
    for (const rule of rules) {
      if (!rule.allow.owner) continue;
      rule.allow.owner = false;
      if (!rule.allow.roles.some((role) => role.name === "owner")) {
        rule.allow.roles.push({ ...ownerRole.name, location: rule.allow.location ?? ownerRole.name.location });
      }
    }
  }
}

// packages/isl/parser/src/errors.ts
var LEXER_ERRORS = {
  UNEXPECTED_CHARACTER: { code: "L001" },
  UNTERMINATED_STRING: { code: "L002" },
  UNTERMINATED_REGEX: { code: "L003" },
  INVALID_ESCAPE: { code: "L004" },
  INVALID_NUMBER: { code: "L005" },
  UNTERMINATED_COMMENT: { code: "L006" }
};
var PARSER_ERRORS = {
  UNEXPECTED_TOKEN: { code: "P001" },
  EXPECTED_TOKEN: { code: "P002" },
  EXPECTED_IDENTIFIER: { code: "P003" },
  EXPECTED_TYPE: { code: "P004" },
  EXPECTED_EXPRESSION: { code: "P005" },
  MISSING_CLOSING_BRACE: { code: "P006" },
  MISSING_CLOSING_PAREN: { code: "P007" },
  MISSING_CLOSING_BRACKET: { code: "P008" },
  DUPLICATE_FIELD: { code: "P009" },
  DUPLICATE_ENTITY: { code: "P010" },
  DUPLICATE_BEHAVIOR: { code: "P011" },
  DUPLICATE_TYPE: { code: "P012" },
  MISSING_VERSION: { code: "P013" },
  INVALID_CONSTRAINT: { code: "P014" },
  INVALID_ANNOTATION: { code: "P015" },
  INVALID_LIFECYCLE: { code: "P016" },
  EXPECTED_STATEMENT: { code: "P017" },
  INVALID_OPERATOR: { code: "P018" },
  UNCLOSED_BLOCK: { code: "P019" }
};
var ISL_KEYWORDS = [
  "domain",
  "entity",
  "behavior",
  "type",
  "enum",
  "view",
  "policy",
  "invariants",
  "scenarios",
  "chaos",
  "input",
  "output",
  "success",
  "errors",
  "preconditions",
  "postconditions",
  "temporal",
  "security",
  "version",
  "owner",
  "use",
  "imports",
  "from",
  "lifecycle",
  "actors",
  "description",
  "when",
  "retriable",
  "retry_after",
  "eventually",
  "always",
  "within",
  "never",
  "immediately",
  "requires",
  "rate_limit",
  "compliance",
  "given",
  "then",
  "inject",
  // Full-stack keywords
  "api",
  "endpoint",
  "storage",
  "workflow",
  "event",
  "handler",
  "screen",
  "config",
  "middleware",
  "auth",
  "params",
  "headers",
  "body",
  "engine",
  "table",
  "indexes",
  "form",
  "component",
  "navigation",
  "env",
  "secret",
  "emits",
  "subscribes",
  "step",
  "parallel",
  "await",
  "retry",
  "rollback",
  "submit",
  "layout"
];
function findSimilar(target, candidates, options = {}) {
  const maxDistance = options.maxDistance ?? 3;
  const results = [];
  for (const candidate of candidates) {
    const distance = levenshteinDistance(target.toLowerCase(), candidate.toLowerCase());
    if (distance <= maxDistance) {
      results.push({ value: candidate, distance });
    }
  }
  return results.sort((a, b) => a.distance - b.distance);
}
function levenshteinDistance(a, b) {
  const matrix = [];
  for (let i = 0; i <= b.length; i++) {
    matrix[i] = [i];
  }
  for (let j = 0; j <= a.length; j++) {
    matrix[0][j] = j;
  }
  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      const cost = a[j - 1] === b[i - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        // deletion
        matrix[i][j - 1] + 1,
        // insertion
        matrix[i - 1][j - 1] + cost
        // substitution
      );
    }
  }
  return matrix[b.length][a.length];
}
var ErrorCode = {
  // Lexer errors (E0001-E0099)
  UNEXPECTED_CHARACTER: LEXER_ERRORS.UNEXPECTED_CHARACTER.code,
  UNTERMINATED_STRING: LEXER_ERRORS.UNTERMINATED_STRING.code,
  UNTERMINATED_REGEX: LEXER_ERRORS.UNTERMINATED_REGEX.code,
  INVALID_ESCAPE: LEXER_ERRORS.INVALID_ESCAPE.code,
  INVALID_NUMBER: LEXER_ERRORS.INVALID_NUMBER.code,
  UNTERMINATED_COMMENT: LEXER_ERRORS.UNTERMINATED_COMMENT.code,
  // Parser errors (E0100-E0199)
  UNEXPECTED_TOKEN: PARSER_ERRORS.UNEXPECTED_TOKEN.code,
  EXPECTED_TOKEN: PARSER_ERRORS.EXPECTED_TOKEN.code,
  EXPECTED_IDENTIFIER: PARSER_ERRORS.EXPECTED_IDENTIFIER.code,
  EXPECTED_TYPE: PARSER_ERRORS.EXPECTED_TYPE.code,
  EXPECTED_EXPRESSION: PARSER_ERRORS.EXPECTED_EXPRESSION.code,
  MISSING_CLOSING_BRACE: PARSER_ERRORS.MISSING_CLOSING_BRACE.code,
  MISSING_CLOSING_PAREN: PARSER_ERRORS.MISSING_CLOSING_PAREN.code,
  MISSING_CLOSING_BRACKET: PARSER_ERRORS.MISSING_CLOSING_BRACKET.code,
  DUPLICATE_FIELD: PARSER_ERRORS.DUPLICATE_FIELD.code,
  DUPLICATE_ENTITY: PARSER_ERRORS.DUPLICATE_ENTITY.code,
  DUPLICATE_BEHAVIOR: PARSER_ERRORS.DUPLICATE_BEHAVIOR.code,
  DUPLICATE_TYPE: PARSER_ERRORS.DUPLICATE_TYPE.code,
  MISSING_VERSION: PARSER_ERRORS.MISSING_VERSION.code,
  INVALID_CONSTRAINT: PARSER_ERRORS.INVALID_CONSTRAINT.code,
  INVALID_ANNOTATION: PARSER_ERRORS.INVALID_ANNOTATION.code,
  INVALID_LIFECYCLE: PARSER_ERRORS.INVALID_LIFECYCLE.code,
  EXPECTED_STATEMENT: PARSER_ERRORS.EXPECTED_STATEMENT.code,
  INVALID_OPERATOR: PARSER_ERRORS.INVALID_OPERATOR.code,
  UNCLOSED_BLOCK: PARSER_ERRORS.UNCLOSED_BLOCK.code,
  // Legacy semantic codes (deprecated - use typechecker)
  UNDEFINED_TYPE: "E0201",
  UNDEFINED_REFERENCE: "E0300",
  TYPE_MISMATCH: "E0200",
  INVALID_FIELD_REFERENCE: "E0202"
};
var ParseError = class extends Error {
  code;
  location;
  related;
  notes;
  help;
  constructor(message, code, location, related = [], notes = [], help = []) {
    super(message);
    this.name = "ParseError";
    this.code = code;
    this.location = location;
    this.related = related;
    this.notes = notes;
    this.help = help;
  }
  toDiagnostic() {
    return {
      severity: "error",
      code: this.code,
      message: this.message,
      location: this.location,
      source: "parser",
      relatedInformation: this.related.length > 0 ? this.related : void 0,
      notes: this.notes.length > 0 ? this.notes : void 0,
      help: this.help.length > 0 ? this.help : void 0
    };
  }
};
var ErrorCollector = class {
  diagnostics = [];
  maxErrors;
  constructor(maxErrors = 100) {
    this.maxErrors = maxErrors;
  }
  add(diagnostic) {
    if (this.diagnostics.length < this.maxErrors) {
      this.diagnostics.push(diagnostic);
    }
  }
  addError(message, code, location, related, notes, help) {
    this.add({
      severity: "error",
      code,
      message,
      location,
      source: "parser",
      relatedInformation: related,
      notes,
      help
    });
  }
  addWarning(message, code, location, help) {
    this.add({
      severity: "warning",
      code,
      message,
      location,
      source: "parser",
      help
    });
  }
  hasErrors() {
    return this.diagnostics.some((d) => d.severity === "error");
  }
  getErrors() {
    return this.diagnostics.filter((d) => d.severity === "error");
  }
  getWarnings() {
    return this.diagnostics.filter((d) => d.severity === "warning");
  }
  getAll() {
    return [...this.diagnostics];
  }
  clear() {
    this.diagnostics = [];
  }
  count() {
    return this.diagnostics.length;
  }
  isFull() {
    return this.diagnostics.length >= this.maxErrors;
  }
};
function unexpectedToken(token, expected) {
  const message = expected ? `Unexpected token '${token.value}', expected ${expected}` : `Unexpected token '${token.value}'`;
  const help = [];
  if (token.type === "IDENTIFIER") {
    const suggestions = findSimilar(token.value, ISL_KEYWORDS, { maxDistance: 2 });
    if (suggestions.length > 0) {
      help.push(`Did you mean '${suggestions[0].value}'?`);
    }
  }
  return new ParseError(message, ErrorCode.UNEXPECTED_TOKEN, token.location, [], [], help);
}
function expectedToken(expected, got, location) {
  return new ParseError(
    `Expected ${expected}, got '${got.value}'`,
    ErrorCode.EXPECTED_TOKEN,
    location ?? got.location
  );
}
var SYNC_TOKENS = /* @__PURE__ */ new Set([
  "DOMAIN",
  "ENTITY",
  "BEHAVIOR",
  "TYPE",
  "ENUM",
  "VIEW",
  "POLICY",
  "INVARIANTS",
  "SCENARIOS",
  "CHAOS",
  "INPUT",
  "OUTPUT",
  "PRECONDITIONS",
  "POSTCONDITIONS",
  "TEMPORAL",
  "SECURITY",
  "RBRACE",
  "EOF"
]);

// packages/isl/parser/src/parser-limits.ts
var DEFAULT_PARSER_LIMITS = {
  maxFileSize: 10 * 1024 * 1024,
  // 10MB (more lenient for normal use)
  maxTokens: 1e6,
  maxDepth: 1e4,
  maxStringLength: 1e6,
  maxIdentifierLength: 1e5,
  enabled: true
};
var ParserLimitError = class extends Error {
  constructor(limit, value, max, message) {
    super(message ?? `Parser limit exceeded: ${limit} = ${value} (max: ${max})`);
    this.limit = limit;
    this.value = value;
    this.max = max;
    this.name = "ParserLimitError";
  }
};
function checkParserLimits(input, limits = DEFAULT_PARSER_LIMITS) {
  if (!limits.enabled) {
    return;
  }
  const size = new TextEncoder().encode(input).length;
  if (size > limits.maxFileSize) {
    throw new ParserLimitError(
      "maxFileSize",
      size,
      limits.maxFileSize,
      `Input size ${size} bytes exceeds maximum ${limits.maxFileSize} bytes`
    );
  }
  const stringRegex = /(["'])(?:(?=(\\?))\2.)*?\1/g;
  let match;
  while ((match = stringRegex.exec(input)) !== null) {
    const strLength = match[0].length - 2;
    if (strLength > limits.maxStringLength) {
      throw new ParserLimitError(
        "maxStringLength",
        strLength,
        limits.maxStringLength,
        `String literal length ${strLength} exceeds maximum ${limits.maxStringLength}`
      );
    }
  }
  const identifierRegex = /\b[a-zA-Z_][a-zA-Z0-9_]{1000,}\b/g;
  if (identifierRegex.test(input)) {
    throw new ParserLimitError(
      "maxIdentifierLength",
      -1,
      limits.maxIdentifierLength,
      "Identifier length exceeds maximum"
    );
  }
}

// packages/isl/parser/src/base-parser.ts
var Parser = class {
  tokens = [];
  current = 0;
  filename;
  errors;
  _panicMode = false;
  limits;
  parseDepth = 0;
  /**
   * >0 while parsing a `-`-bulleted obligation list (preconditions / invariants /
   * postcondition predicates / …). In that context parseAdditive treats a `-` that
   * BEGINS a new line and is followed by an expression-start token as the NEXT
   * bullet rather than a subtraction, so each bulleted line parses as its own
   * clause instead of folding into one `a > 0 - b > 0` chain.
   * See parseBulletedExpression / parseAdditive / isObligationBulletFollower.
   */
  bulletedListDepth = 0;
  /**
   * Tokens that can start an obligation after a bullet `-`.
   * Must stay aligned with skipOptionalBullet — unparse parenthesizes
   * BinaryExpr, so the common form is `- (expr)` (LPAREN), not `- ident`.
   */
  isObligationBulletFollower(token) {
    if (!token) return false;
    return token.type === "IDENTIFIER" || token.type === "KEYWORD" || token.kind === "LPAREN" || token.kind === "NOT";
  }
  get inPanicMode() {
    return this._panicMode;
  }
  constructor(filename = "<input>", limits) {
    this.filename = filename;
    this.errors = new ErrorCollector();
    this.limits = limits ?? DEFAULT_PARSER_LIMITS;
  }
  incrementDepth() {
    this.parseDepth++;
  }
  decrementDepth() {
    this.parseDepth--;
  }
  checkDepth() {
    if (this.limits.enabled && this.parseDepth >= this.limits.maxDepth) {
      throw new Error("Max parse depth exceeded");
    }
    this.incrementDepth();
  }
  currentToken() {
    return this.tokens[this.current] ?? this.eofToken();
  }
  previousToken() {
    return this.tokens[this.current - 1] ?? this.eofToken();
  }
  peekNextToken() {
    return this.tokens[this.current + 1];
  }
  eofToken() {
    return {
      type: "EOF",
      kind: "EOF",
      value: "",
      location: {
        file: this.filename,
        line: 1,
        column: 1,
        endLine: 1,
        endColumn: 1
      }
    };
  }
  currentLocation() {
    return this.currentToken().location;
  }
  isAtEnd() {
    return this.currentToken().kind === "EOF";
  }
  check(kind) {
    if (this.isAtEnd()) return false;
    return this.currentToken().kind === kind;
  }
  match(kind) {
    if (this.check(kind)) {
      this.advance();
      return true;
    }
    return false;
  }
  advance() {
    if (!this.isAtEnd()) {
      this.current++;
    }
    return this.tokens[this.current - 1] ?? this.eofToken();
  }
  expect(kind, message) {
    if (this.check(kind)) {
      return this.advance();
    }
    throw expectedToken(message, this.currentToken());
  }
  synchronize() {
    this._panicMode = true;
    this.advance();
    while (!this.isAtEnd()) {
      if (SYNC_TOKENS.has(this.currentToken().kind)) {
        this._panicMode = false;
        return;
      }
      this.advance();
    }
    this._panicMode = false;
  }
};

// packages/isl/parser/src/ast.ts
function mergeLocations(start, end) {
  return {
    file: start.file,
    line: start.line,
    column: start.column,
    endLine: end.endLine,
    endColumn: end.endColumn
  };
}

// packages/isl/parser/src/expression-parser.ts
var DOT_DURATION_UNITS = {
  ms: "ms",
  s: "seconds",
  second: "seconds",
  seconds: "seconds",
  m: "minutes",
  minute: "minutes",
  minutes: "minutes",
  h: "hours",
  hour: "hours",
  hours: "hours",
  d: "days",
  day: "days",
  days: "days"
};
var ExpressionParser = class extends Parser {
  parseExpression() {
    this.checkDepth();
    try {
      return this.parseTernary();
    } finally {
      this.decrementDepth();
    }
  }
  /** C-style ternary `cond ? a : b`, lower precedence than everything else. */
  parseTernary() {
    const condition = this.parseOr();
    if (this.check("QUESTION")) {
      this.advance();
      const thenBranch = this.parseTernary();
      this.expect("COLON", "Expected ':'");
      const elseBranch = this.parseTernary();
      return {
        kind: "ConditionalExpr",
        condition,
        thenBranch,
        elseBranch,
        location: mergeLocations(condition.location, elseBranch.location)
      };
    }
    return condition;
  }
  parseOr() {
    let left = this.parseAnd();
    while (this.check("OR") || this.currentToken().value === "or") {
      this.advance();
      const right = this.parseAnd();
      left = {
        kind: "BinaryExpr",
        operator: "or",
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseAnd() {
    let left = this.parseImplies();
    while (this.check("AND") || this.currentToken().value === "and") {
      this.advance();
      const right = this.parseImplies();
      left = {
        kind: "BinaryExpr",
        operator: "and",
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseImplies() {
    let left = this.parseEquality();
    while (this.check("IMPLIES") || this.currentToken().value === "implies" || this.check("IFF") || this.currentToken().value === "iff") {
      const op = this.currentToken().value === "iff" ? "iff" : "implies";
      this.advance();
      const right = this.parseEquality();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseEquality() {
    let left = this.parseComparison();
    while (this.check("EQUALS") || this.check("NOT_EQUALS") || this.currentToken().value === "is") {
      const op = this.currentToken().kind === "NOT_EQUALS" ? "!=" : "==";
      this.advance();
      const right = this.parseComparison();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseComparison() {
    let left = this.parseAdditive();
    while (this.check("LT") || this.check("GT") || this.check("LTE") || this.check("GTE") || this.check("IN") || this.currentToken().value === "in") {
      let op;
      switch (this.currentToken().kind) {
        case "LT":
          op = "<";
          break;
        case "GT":
          op = ">";
          break;
        case "LTE":
          op = "<=";
          break;
        case "GTE":
          op = ">=";
          break;
        default:
          op = "in";
          break;
      }
      this.advance();
      const right = this.parseAdditive();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseAdditive() {
    let left = this.parseMultiplicative();
    while (this.check("PLUS") || this.check("MINUS")) {
      if (this.check("MINUS") && this.bulletedListDepth > 0) {
        const newlineLed = this.currentToken().location.line > this.previousToken().location.line;
        if (newlineLed && this.isObligationBulletFollower(this.peekNextToken())) {
          break;
        }
      }
      const op = this.currentToken().kind === "PLUS" ? "+" : "-";
      this.advance();
      const right = this.parseMultiplicative();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseMultiplicative() {
    let left = this.parseUnary();
    while (this.check("STAR") || this.check("SLASH") || this.check("PERCENT")) {
      let op;
      switch (this.currentToken().kind) {
        case "STAR":
          op = "*";
          break;
        case "SLASH":
          op = "/";
          break;
        default:
          op = "%";
          break;
      }
      this.advance();
      const right = this.parseUnary();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseUnary() {
    if (this.check("NOT") || this.currentToken().value === "not") {
      const start = this.advance();
      const operand = this.parseUnary();
      return {
        kind: "UnaryExpr",
        operator: "not",
        operand,
        location: mergeLocations(start.location, operand.location)
      };
    }
    if (this.check("MINUS")) {
      const start = this.advance();
      const operand = this.parseUnary();
      return {
        kind: "UnaryExpr",
        operator: "-",
        operand,
        location: mergeLocations(start.location, operand.location)
      };
    }
    return this.parsePostfix();
  }
  parsePostfix() {
    let expr = this.parsePrimary();
    while (true) {
      if (this.check("QUESTION") && this.peekNextToken()?.kind === "DOT") {
        this.advance();
        this.advance();
        const property = this.parseIdentifier();
        expr = {
          kind: "MemberExpr",
          object: expr,
          property,
          location: mergeLocations(expr.location, property.location)
        };
      } else if (this.check("DOT")) {
        this.advance();
        const property = this.parseIdentifier();
        expr = {
          kind: "MemberExpr",
          object: expr,
          property,
          location: mergeLocations(expr.location, property.location)
        };
      } else if (this.check("LPAREN")) {
        this.advance();
        const args = [];
        const argNames = [];
        while (!this.check("RPAREN") && !this.isAtEnd()) {
          const argToken = this.currentToken();
          let argName;
          if ((argToken.type === "IDENTIFIER" || argToken.type === "KEYWORD") && this.peekNextToken()?.kind === "COLON") {
            argName = argToken.value;
            this.advance();
            this.advance();
          }
          argNames.push(argName);
          if ((argToken.type === "IDENTIFIER" || argToken.type === "KEYWORD") && this.peekNextToken()?.kind === "FAT_ARROW") {
            const param = this.parseIdentifier();
            this.advance();
            const body = this.parseExpression();
            args.push({
              kind: "LambdaExpr",
              params: [param],
              body,
              location: mergeLocations(param.location, body.location)
            });
          } else {
            args.push(this.parseExpression());
          }
          this.match("COMMA");
        }
        const end = this.expect("RPAREN", "Expected ')'");
        expr = {
          kind: "CallExpr",
          callee: expr,
          arguments: args,
          ...argNames.some((n) => n !== void 0) ? { argumentNames: argNames } : {},
          location: mergeLocations(expr.location, end.location)
        };
      } else if (this.check("LBRACKET")) {
        this.advance();
        const index = this.parseExpression();
        const end = this.expect("RBRACKET", "Expected ']'");
        expr = {
          kind: "IndexExpr",
          object: expr,
          index,
          location: mergeLocations(expr.location, end.location)
        };
      } else {
        break;
      }
    }
    return expr;
  }
  parsePrimary() {
    const token = this.currentToken();
    if (token.value === "if" && (token.type === "IDENTIFIER" || token.type === "KEYWORD")) {
      this.advance();
      const condition = this.parseExpression();
      if (this.check("THEN") || this.currentToken().value === "then") this.advance();
      const thenBranch = this.parseExpression();
      if (this.currentToken().value === "else") this.advance();
      const elseBranch = this.parseExpression();
      return {
        kind: "ConditionalExpr",
        condition,
        thenBranch,
        elseBranch,
        location: mergeLocations(token.location, elseBranch.location)
      };
    }
    if ((token.value === "forall" || token.value === "exists") && (token.type === "IDENTIFIER" || token.type === "KEYWORD")) {
      this.advance();
      const variable = this.parseIdentifier();
      while (this.match("COMMA")) this.parseIdentifier();
      let collection;
      if (this.check("COLON")) {
        this.advance();
        const typeName = this.parseQualifiedName();
        collection = {
          kind: "Identifier",
          name: typeName.parts.map((p) => p.name).join("."),
          location: typeName.location
        };
      } else {
        if (this.currentToken().value === "in") this.advance();
        collection = this.parseExpression();
      }
      if (this.check("PIPE")) this.advance();
      else if (this.check("FAT_ARROW")) this.advance();
      else this.expect("PIPE", "Expected '|' or '=>'");
      const predicate = this.parseExpression();
      return {
        kind: "QuantifierExpr",
        quantifier: token.value === "forall" ? "all" : "any",
        variable,
        collection,
        predicate,
        location: mergeLocations(token.location, predicate.location)
      };
    }
    if (token.kind === "OLD" || token.value === "old") {
      return this.parseOldExpr();
    }
    if (token.kind === "RESULT" || token.value === "result") {
      return this.parseResultExpr();
    }
    if (token.kind === "NOW" || token.value === "now") {
      this.advance();
      let end = token.location;
      if (this.check("LPAREN") && this.peekNextToken()?.kind === "RPAREN") {
        this.advance();
        end = this.advance().location;
      }
      return {
        kind: "CallExpr",
        callee: { kind: "Identifier", name: "now", location: token.location },
        arguments: [],
        location: mergeLocations(token.location, end)
      };
    }
    if (token.kind === "THIS" || token.value === "this") {
      this.advance();
      return { kind: "Identifier", name: "this", location: token.location };
    }
    if ((token.kind === "ALL" || token.kind === "ANY" || token.kind === "NONE" || token.kind === "COUNT" || token.kind === "SUM" || token.kind === "FILTER") && this.peekNextToken()?.kind === "LPAREN") {
      return this.parseQuantifier();
    }
    if (token.type === "STRING") {
      return this.parseStringLiteral();
    }
    if (token.type === "NUMBER") {
      return this.parseNumberLiteral();
    }
    if (token.type === "BOOLEAN") {
      return this.parseBooleanLiteral();
    }
    if (token.type === "DURATION") {
      return this.parseDurationLiteral();
    }
    if (token.type === "REGEX") {
      return this.parseRegexLiteral();
    }
    if (this.check("LBRACKET")) {
      return this.parseListLiteral();
    }
    if (this.check("LPAREN")) {
      return this.parseParenOrLambda();
    }
    if (this.check("LBRACE")) {
      return this.parseMapLiteral();
    }
    if (token.type === "IDENTIFIER" || token.type === "KEYWORD") {
      return this.parseIdentifier();
    }
    throw unexpectedToken(token, "expression");
  }
  parseOldExpr() {
    const start = this.advance();
    this.expect("LPAREN", "Expected '('");
    const expression = this.parseExpression();
    const end = this.expect("RPAREN", "Expected ')'");
    return {
      kind: "OldExpr",
      expression,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseResultExpr() {
    const start = this.advance();
    let property;
    if (this.check("DOT")) {
      this.advance();
      property = this.parseIdentifier();
    }
    return {
      kind: "ResultExpr",
      property,
      location: property ? mergeLocations(start.location, property.location) : start.location
    };
  }
  parseQuantifier() {
    const start = this.currentToken();
    const quantifier = start.value;
    this.advance();
    this.expect("LPAREN", "Expected '('");
    const collection = this.parseExpression();
    let variable;
    let predicate;
    if (this.match("COMMA")) {
      variable = this.parseIdentifier();
      this.expect("FAT_ARROW", "Expected '=>'");
      predicate = this.parseExpression();
    } else {
      variable = { kind: "Identifier", name: "_", location: collection.location };
      predicate = collection;
    }
    const end = this.expect("RPAREN", "Expected ')'");
    return {
      kind: "QuantifierExpr",
      quantifier,
      variable,
      collection,
      predicate,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseListLiteral() {
    const start = this.expect("LBRACKET", "Expected '['");
    const elements = [];
    while (!this.check("RBRACKET") && !this.isAtEnd()) {
      elements.push(this.parseExpression());
      this.match("COMMA");
    }
    const end = this.expect("RBRACKET", "Expected ']'");
    return {
      kind: "ListExpr",
      elements,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseMapLiteral() {
    const start = this.expect("LBRACE", "Expected '{'");
    const entries = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.parseExpression();
      this.expect("COLON", "Expected ':'");
      const value = this.parseExpression();
      entries.push({
        kind: "MapEntry",
        key,
        value,
        location: mergeLocations(key.location, value.location)
      });
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "MapExpr",
      entries,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseParenOrLambda() {
    const start = this.expect("LPAREN", "Expected '('");
    if (this.check("RPAREN")) {
      this.advance();
      if (this.check("FAT_ARROW")) {
        this.advance();
        const body = this.parseExpression();
        return {
          kind: "LambdaExpr",
          params: [],
          body,
          location: mergeLocations(start.location, body.location)
        };
      }
      throw unexpectedToken(this.currentToken(), "expression");
    }
    const first = this.parseExpression();
    if (this.check("RPAREN")) {
      this.advance();
      if (this.check("FAT_ARROW")) {
        this.advance();
        const body = this.parseExpression();
        const params = first.kind === "Identifier" ? [first] : [];
        return {
          kind: "LambdaExpr",
          params,
          body,
          location: mergeLocations(start.location, body.location)
        };
      }
      return first;
    }
    if (this.check("COMMA")) {
      const params = first.kind === "Identifier" ? [first] : [];
      while (this.match("COMMA")) {
        if (this.check("RPAREN")) break;
        const param = this.parseIdentifier();
        params.push(param);
      }
      this.expect("RPAREN", "Expected ')'");
      if (this.check("FAT_ARROW")) {
        this.advance();
        const body = this.parseExpression();
        return {
          kind: "LambdaExpr",
          params,
          body,
          location: mergeLocations(start.location, body.location)
        };
      }
    }
    this.expect("RPAREN", "Expected ')'");
    return first;
  }
  // ============================================================================
  // LITERAL PARSING
  // ============================================================================
  parseIdentifier() {
    const token = this.currentToken();
    if (token.type !== "IDENTIFIER" && token.type !== "KEYWORD") {
      throw expectedToken("identifier", token);
    }
    this.advance();
    return {
      kind: "Identifier",
      name: token.value,
      location: token.location
    };
  }
  parseQualifiedName() {
    const parts = [this.parseIdentifier()];
    while (this.check("DOT")) {
      this.advance();
      parts.push(this.parseIdentifier());
    }
    const lastPart = parts[parts.length - 1];
    return {
      kind: "QualifiedName",
      parts,
      location: lastPart ? mergeLocations(parts[0].location, lastPart.location) : parts[0].location
    };
  }
  parseStringLiteral() {
    const token = this.expect("STRING_LITERAL", "string literal");
    return {
      kind: "StringLiteral",
      value: token.value,
      location: token.location
    };
  }
  parseNumberLiteral() {
    const token = this.currentToken();
    if (token.type !== "NUMBER") {
      throw expectedToken("number", token);
    }
    this.advance();
    const value = parseFloat(token.value);
    return {
      kind: "NumberLiteral",
      value,
      isFloat: token.value.includes("."),
      location: token.location
    };
  }
  parseBooleanLiteral() {
    const token = this.currentToken();
    if (token.type !== "BOOLEAN") {
      throw expectedToken("boolean", token);
    }
    this.advance();
    return {
      kind: "BooleanLiteral",
      value: token.value === "true",
      location: token.location
    };
  }
  parseDurationLiteral() {
    const token = this.currentToken();
    if (token.type === "NUMBER") {
      const numToken = this.advance();
      if (this.check("DOT")) {
        this.advance();
        const unitToken = this.currentToken();
        const unit = DOT_DURATION_UNITS[unitToken.value];
        if (!unit) {
          throw expectedToken("duration unit (ms, s, m, h, d, seconds, minutes, hours, days)", unitToken);
        }
        this.advance();
        return {
          kind: "DurationLiteral",
          value: parseFloat(numToken.value),
          unit,
          location: mergeLocations(numToken.location, unitToken.location)
        };
      }
      return {
        kind: "DurationLiteral",
        value: parseFloat(numToken.value),
        unit: "ms",
        location: numToken.location
      };
    }
    if (token.type === "DURATION") {
      this.advance();
      const match = token.value.match(/^(\d+(?:\.\d+)?)(ms|seconds|minutes|hours|days|s|m|h|d)$/);
      if (match) {
        const unitMap = {
          ms: "ms",
          s: "seconds",
          seconds: "seconds",
          m: "minutes",
          minutes: "minutes",
          h: "hours",
          hours: "hours",
          d: "days",
          days: "days"
        };
        const rawUnit = match[2] ?? "ms";
        const unit = unitMap[rawUnit] ?? "ms";
        return {
          kind: "DurationLiteral",
          value: parseFloat(match[1] ?? "0"),
          unit,
          location: token.location
        };
      }
    }
    throw expectedToken("duration", token);
  }
  parseRegexLiteral() {
    const token = this.currentToken();
    if (token.type !== "REGEX") {
      throw expectedToken("regex", token);
    }
    this.advance();
    const match = token.value.match(/^\/(.*)\/([a-z]*)$/);
    return {
      kind: "RegexLiteral",
      pattern: match?.[1] ?? token.value,
      flags: match?.[2] ?? "",
      location: token.location
    };
  }
  parseLiteral() {
    const token = this.currentToken();
    switch (token.type) {
      case "STRING":
        return this.parseStringLiteral();
      case "NUMBER":
        return this.parseNumberLiteral();
      case "BOOLEAN":
        return this.parseBooleanLiteral();
      case "DURATION":
        return this.parseDurationLiteral();
      case "REGEX":
        return this.parseRegexLiteral();
      default:
        throw expectedToken("literal", token);
    }
  }
};

// packages/isl/parser/src/tokens.ts
var KEYWORDS = /* @__PURE__ */ new Map([
  // Top-level
  ["domain", "DOMAIN"],
  ["version", "VERSION"],
  ["owner", "OWNER"],
  ["use", "USE"],
  ["imports", "IMPORTS"],
  ["from", "FROM"],
  ["as", "AS"],
  // Declarations
  ["type", "TYPE"],
  ["enum", "ENUM"],
  ["entity", "ENTITY"],
  ["behavior", "BEHAVIOR"],
  ["view", "VIEW"],
  ["policy", "POLICY"],
  ["invariants", "INVARIANTS"],
  ["scenarios", "SCENARIOS"],
  ["chaos", "CHAOS"],
  ["composition", "COMPOSITION"],
  // Behavior parts
  ["input", "INPUT"],
  ["output", "OUTPUT"],
  ["success", "SUCCESS"],
  ["errors", "ERRORS"],
  ["when", "WHEN"],
  ["retriable", "RETRIABLE"],
  ["retry_after", "RETRY_AFTER"],
  ["returns", "RETURNS"],
  // Shorthand syntax (canonical)
  ["pre", "PRE"],
  ["post", "POST"],
  // Verbose syntax (deprecated, but still supported)
  ["preconditions", "PRECONDITIONS"],
  ["postconditions", "POSTCONDITIONS"],
  ["implies", "IMPLIES"],
  ["description", "DESCRIPTION"],
  ["actors", "ACTORS"],
  ["must", "MUST"],
  ["lifecycle", "LIFECYCLE"],
  // Temporal
  ["temporal", "TEMPORAL"],
  ["eventually", "EVENTUALLY"],
  ["always", "ALWAYS"],
  ["within", "WITHIN"],
  ["never", "NEVER"],
  ["immediately", "IMMEDIATELY"],
  ["response", "TEMPORAL"],
  // contextual
  // Security
  ["security", "SECURITY"],
  ["requires", "REQUIRES"],
  ["rate_limit", "RATE_LIMIT"],
  ["compliance", "COMPLIANCE"],
  ["authentication", "AUTHENTICATED"],
  ["authenticated", "AUTHENTICATED"],
  // Observability
  ["observability", "OBSERVABILITY"],
  ["metrics", "METRICS"],
  ["traces", "TRACES"],
  ["logs", "LOGS"],
  ["span", "SPAN"],
  ["counter", "COUNTER"],
  ["gauge", "GAUGE"],
  ["histogram", "HISTOGRAM"],
  ["by", "BY"],
  ["on", "ON"],
  ["level", "LEVEL"],
  ["include", "INCLUDE"],
  ["exclude", "EXCLUDE"],
  // Scenarios
  ["given", "GIVEN"],
  ["then", "THEN"],
  ["inject", "INJECT"],
  ["scenario", "SCENARIO"],
  ["expect", "EXPECT"],
  ["with", "WITH"],
  // Views
  ["for", "FOR"],
  ["fields", "FIELDS"],
  ["consistency", "CONSISTENCY"],
  ["cache", "CACHE"],
  ["ttl", "TTL"],
  ["invalidate_on", "INVALIDATE_ON"],
  ["eventual", "EVENTUAL"],
  ["strong", "STRONG"],
  ["strongly_consistent", "STRONGLY_CONSISTENT"],
  // Invariants/Policy
  ["scope", "SCOPE"],
  ["global", "GLOBAL"],
  ["transaction", "TRANSACTION"],
  ["applies_to", "APPLIES_TO"],
  ["rules", "RULES"],
  ["default", "DEFAULT"],
  // Composition
  ["step", "STEP"],
  ["compensations", "COMPENSATIONS"],
  ["timeout", "TIMEOUT"],
  ["on_failure", "ON_FAILURE"],
  // API / Endpoints
  ["api", "API"],
  ["endpoint", "ENDPOINT"],
  ["GET", "GET"],
  ["POST", "POST_METHOD"],
  ["PUT", "PUT"],
  ["PATCH", "PATCH"],
  ["DELETE", "DELETE_METHOD"],
  ["websocket", "WEBSOCKET"],
  ["graphql", "GRAPHQL"],
  ["query", "QUERY"],
  ["mutation", "MUTATION"],
  ["subscription", "SUBSCRIPTION"],
  ["middleware", "MIDDLEWARE"],
  ["cors", "CORS"],
  ["auth", "AUTH"],
  ["body", "BODY"],
  ["params", "PARAMS"],
  ["headers", "HEADERS"],
  // Storage / Persistence
  ["storage", "STORAGE"],
  ["engine", "ENGINE"],
  ["table", "TABLE"],
  ["collection", "COLLECTION"],
  ["indexes", "INDEXES"],
  ["migrations", "MIGRATIONS"],
  ["seeds", "SEEDS"],
  // Relationships
  ["owns", "OWNS"],
  ["belongs_to", "BELONGS_TO"],
  ["has_many", "HAS_MANY"],
  ["has_one", "HAS_ONE"],
  ["many_to_many", "MANY_TO_MANY"],
  // Computed
  ["computed", "COMPUTED"],
  // Workflows
  ["workflow", "WORKFLOW"],
  ["parallel", "PARALLEL"],
  ["await", "AWAIT_KW"],
  ["retry", "RETRY"],
  ["rollback", "ROLLBACK"],
  // Events
  ["event", "EVENT"],
  ["emits", "EMITS"],
  ["subscribes", "SUBSCRIBES"],
  ["handler", "HANDLER"],
  ["async", "ASYNC_KW"],
  // Screens / UI
  ["screen", "SCREEN"],
  ["component", "COMPONENT"],
  ["form", "FORM"],
  ["layout", "LAYOUT"],
  ["navigation", "NAVIGATION"],
  ["submit", "SUBMIT"],
  ["validate", "VALIDATE"],
  // Config / Environment
  ["config", "CONFIG"],
  ["env", "ENV"],
  ["secret", "SECRET"],
  ["database", "DATABASE"],
  ["port", "PORT"],
  // Types
  ["String", "STRING_TYPE"],
  ["Int", "INT_TYPE"],
  ["Decimal", "DECIMAL_TYPE"],
  ["Boolean", "BOOLEAN_TYPE"],
  ["Timestamp", "TIMESTAMP_TYPE"],
  ["UUID", "UUID_TYPE"],
  ["Duration", "DURATION_TYPE"],
  ["List", "LIST"],
  ["Map", "MAP"],
  // Boolean
  ["true", "TRUE"],
  ["false", "FALSE"],
  // Logical operators
  ["and", "AND"],
  ["or", "OR"],
  ["not", "NOT"],
  ["in", "IN"],
  ["iff", "IFF"],
  // Quantifiers
  ["all", "ALL"],
  ["any", "ANY"],
  ["none", "NONE"],
  ["count", "COUNT"],
  ["sum", "SUM"],
  ["filter", "FILTER"],
  // Special expressions
  ["old", "OLD"],
  ["result", "RESULT"],
  ["now", "NOW"],
  ["this", "THIS"],
  // Other
  ["per", "PER"],
  ["references", "REFERENCES"],
  ["is", "EQUALS"],
  // contextual equals
  ["error", "ERROR"],
  ["any_error", "ANY"]
]);
var DURATION_UNITS = [
  "seconds",
  "minutes",
  "hours",
  "days",
  "ms",
  "s",
  "m",
  "h",
  "d"
];
function isPrimitiveType(name) {
  return [
    "String",
    "Int",
    "Decimal",
    "Boolean",
    "Timestamp",
    "UUID",
    "Duration",
    "Date",
    "Money",
    "File"
  ].includes(name);
}
function createToken(type, kind, value, file, line, column, endLine, endColumn) {
  return {
    type,
    kind,
    value,
    location: { file, line, column, endLine, endColumn }
  };
}

// packages/isl/parser/src/lexer.ts
var Lexer = class {
  source;
  filename;
  pos = 0;
  line = 1;
  column = 1;
  tokens = [];
  errors;
  constructor(source, filename = "<input>", errors) {
    this.source = source;
    this.filename = filename;
    this.errors = errors ?? new ErrorCollector();
  }
  tokenize() {
    this.tokens = [];
    this.pos = 0;
    this.line = 1;
    this.column = 1;
    if (this.source.charCodeAt(0) === 65279) this.pos = 1;
    while (!this.isAtEnd()) {
      const token = this.scanToken();
      if (token) {
        if (token.type !== "WHITESPACE" && token.type !== "NEWLINE") {
          this.tokens.push(token);
        }
      }
    }
    this.tokens.push(this.makeToken("EOF", "EOF", ""));
    return { tokens: this.tokens, errors: this.errors };
  }
  scanToken() {
    const startLine = this.line;
    const startColumn = this.column;
    const c = this.advance();
    if (this.isWhitespace(c)) {
      this.skipWhitespace();
      return null;
    }
    if (c === "\n") {
      this.line++;
      this.column = 1;
      return null;
    }
    if (c === "\r") {
      if (this.peek() === "\n") {
        this.advance();
      }
      this.line++;
      this.column = 1;
      return null;
    }
    if (c === "/") {
      if (this.peek() === "/") {
        return this.lineComment(startLine, startColumn);
      }
      if (this.peek() === "*") {
        return this.blockComment(startLine, startColumn);
      }
      if (this.regexAllowed()) {
        return this.regex(startLine, startColumn);
      }
      return this.makeTokenAt("OPERATOR", "SLASH", "/", startLine, startColumn);
    }
    if (c === "#") {
      return this.lineComment(startLine, startColumn, "#");
    }
    if (c === '"' || c === "'") {
      return this.string(startLine, startColumn, c);
    }
    if (this.isDigit(c)) {
      return this.number(startLine, startColumn, c);
    }
    if (this.isAlpha(c) || c === "_") {
      return this.identifier(startLine, startColumn, c);
    }
    switch (c) {
      case "{":
        return this.makeTokenAt("PUNCTUATION", "LBRACE", "{", startLine, startColumn);
      case "}":
        return this.makeTokenAt("PUNCTUATION", "RBRACE", "}", startLine, startColumn);
      case "(":
        return this.makeTokenAt("PUNCTUATION", "LPAREN", "(", startLine, startColumn);
      case ")":
        return this.makeTokenAt("PUNCTUATION", "RPAREN", ")", startLine, startColumn);
      case "[":
        return this.makeTokenAt("PUNCTUATION", "LBRACKET", "[", startLine, startColumn);
      case "]":
        return this.makeTokenAt("PUNCTUATION", "RBRACKET", "]", startLine, startColumn);
      case ",":
        return this.makeTokenAt("PUNCTUATION", "COMMA", ",", startLine, startColumn);
      case ":": {
        if (this.peek() === ":") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "DOUBLE_COLON", "::", startLine, startColumn);
        }
        return this.makeTokenAt("PUNCTUATION", "COLON", ":", startLine, startColumn);
      }
      case ";":
        return this.makeTokenAt("PUNCTUATION", "SEMICOLON", ";", startLine, startColumn);
      case ".":
        return this.makeTokenAt("PUNCTUATION", "DOT", ".", startLine, startColumn);
      case "?":
        return this.makeTokenAt("PUNCTUATION", "QUESTION", "?", startLine, startColumn);
      case "|": {
        if (this.peek() === "|") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "OR", "||", startLine, startColumn);
        }
        return this.makeTokenAt("PUNCTUATION", "PIPE", "|", startLine, startColumn);
      }
      case "&": {
        if (this.peek() === "&") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "AND", "&&", startLine, startColumn);
        }
        this.errors.addError(
          `Unexpected character '${c}'`,
          ErrorCode.UNEXPECTED_CHARACTER,
          this.makeLocation(startLine, startColumn, this.line, this.column)
        );
        return null;
      }
      case "@":
        return this.makeTokenAt("PUNCTUATION", "AT", "@", startLine, startColumn);
      case "=": {
        if (this.peek() === "=") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "EQUALS", "==", startLine, startColumn);
        }
        if (this.peek() === ">") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "FAT_ARROW", "=>", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "ASSIGN", "=", startLine, startColumn);
      }
      case "!": {
        if (this.peek() === "=") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "NOT_EQUALS", "!=", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "NOT", "!", startLine, startColumn);
      }
      case "<": {
        if (this.peek() === "=") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "LTE", "<=", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "LT", "<", startLine, startColumn);
      }
      case ">": {
        if (this.peek() === "=") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "GTE", ">=", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "GT", ">", startLine, startColumn);
      }
      case "+":
        return this.makeTokenAt("OPERATOR", "PLUS", "+", startLine, startColumn);
      case "-": {
        if (this.peek() === ">") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "ARROW", "->", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "MINUS", "-", startLine, startColumn);
      }
      case "*":
        return this.makeTokenAt("OPERATOR", "STAR", "*", startLine, startColumn);
      case "%":
        return this.makeTokenAt("OPERATOR", "PERCENT", "%", startLine, startColumn);
      default: {
        this.errors.addError(
          `Unexpected character '${c}'`,
          ErrorCode.UNEXPECTED_CHARACTER,
          this.makeLocation(startLine, startColumn, this.line, this.column)
        );
        return null;
      }
    }
  }
  lineComment(startLine, startColumn, prefix = "//") {
    if (prefix === "//") {
      this.advance();
    }
    let value = prefix;
    while (!this.isAtEnd() && this.peek() !== "\n" && this.peek() !== "\r") {
      value += this.advance();
    }
    return this.makeTokenAt("COMMENT", "COMMENT", value, startLine, startColumn);
  }
  blockComment(startLine, startColumn) {
    this.advance();
    let value = "/*";
    while (!this.isAtEnd()) {
      if (this.peek() === "*" && this.peekNext() === "/") {
        value += this.advance();
        value += this.advance();
        break;
      }
      const c = this.advance();
      value += c;
      if (c === "\r" && this.peek() === "\n") {
        value += this.advance();
      }
      if (c === "\n" || c === "\r") {
        this.line++;
        this.column = 1;
      }
    }
    if (!value.endsWith("*/")) {
      this.errors.addError(
        "Unterminated block comment",
        ErrorCode.UNTERMINATED_COMMENT,
        this.makeLocation(startLine, startColumn, this.line, this.column)
      );
    }
    return this.makeTokenAt("COMMENT", "COMMENT", value, startLine, startColumn);
  }
  string(startLine, startColumn, quote = '"') {
    let value = "";
    while (!this.isAtEnd() && this.peek() !== quote) {
      const c = this.peek();
      if (c === "\n" || c === "\r") {
        this.errors.addError(
          "Unterminated string literal",
          ErrorCode.UNTERMINATED_STRING,
          this.makeLocation(startLine, startColumn, this.line, this.column)
        );
        break;
      }
      if (c === "\\") {
        this.advance();
        const escaped = this.advance();
        switch (escaped) {
          case "n":
            value += "\n";
            break;
          case "t":
            value += "	";
            break;
          case "r":
            value += "\r";
            break;
          case "\\":
            value += "\\";
            break;
          case '"':
            value += '"';
            break;
          case "'":
            value += "'";
            break;
          case "/":
            value += "/";
            break;
          default:
            this.errors.addError(
              `Invalid escape sequence '\\${escaped}'`,
              ErrorCode.INVALID_ESCAPE,
              this.makeLocation(this.line, this.column - 2, this.line, this.column)
            );
            value += escaped;
        }
      } else {
        value += this.advance();
      }
    }
    if (this.peek() === quote) {
      this.advance();
    } else {
      this.errors.addError(
        "Unterminated string literal",
        ErrorCode.UNTERMINATED_STRING,
        this.makeLocation(startLine, startColumn, this.line, this.column)
      );
    }
    return this.makeTokenAt("STRING", "STRING_LITERAL", value, startLine, startColumn);
  }
  /**
   * A `/` starts a regex literal only where a value cannot already precede it.
   * After a value-producing token (identifier, number, string, regex, `)`, `]`)
   * a `/` is the division operator; everywhere else it opens a regex. This is
   * the standard JS-lexer heuristic, scoped to the tokens ISL emits.
   */
  regexAllowed() {
    const prev = this.tokens[this.tokens.length - 1];
    if (!prev) return false;
    const REGEX_PRECEDERS = /* @__PURE__ */ new Set([
      "COLON",
      "LPAREN",
      "LBRACKET",
      "LBRACE",
      "COMMA",
      "ASSIGN",
      "FAT_ARROW"
    ]);
    return REGEX_PRECEDERS.has(prev.kind);
  }
  regex(startLine, startColumn) {
    let pattern = "";
    while (!this.isAtEnd() && this.peek() !== "/") {
      const c = this.peek();
      if (c === "\n" || c === "\r") {
        this.errors.addError(
          "Unterminated regex literal",
          ErrorCode.UNTERMINATED_REGEX,
          this.makeLocation(startLine, startColumn, this.line, this.column)
        );
        break;
      }
      if (c === "\\") {
        pattern += this.advance();
        if (!this.isAtEnd()) {
          pattern += this.advance();
        }
      } else {
        pattern += this.advance();
      }
    }
    if (this.peek() === "/") {
      this.advance();
    }
    let flags = "";
    while (this.isAlpha(this.peek())) {
      flags += this.advance();
    }
    const value = `/${pattern}/${flags}`;
    return this.makeTokenAt("REGEX", "REGEX_LITERAL", value, startLine, startColumn);
  }
  number(startLine, startColumn, firstChar) {
    let value = firstChar;
    while (this.isDigit(this.peek())) {
      value += this.advance();
    }
    if (this.peek() === "." && this.isDigit(this.peekNext())) {
      value += this.advance();
      while (this.isDigit(this.peek())) {
        value += this.advance();
      }
    }
    const restOfToken = this.peekWord();
    const sortedUnits = [...DURATION_UNITS].sort((a, b) => b.length - a.length);
    for (const unit of sortedUnits) {
      if (restOfToken.startsWith(unit)) {
        const afterUnit = restOfToken.slice(unit.length);
        const firstCharAfter = afterUnit[0];
        if (afterUnit === "" || firstCharAfter !== void 0 && !this.isAlpha(firstCharAfter) && firstCharAfter !== "_") {
          for (let i = 0; i < unit.length; i++) {
            value += this.advance();
          }
          return this.makeTokenAt("DURATION", "DURATION_LITERAL", value, startLine, startColumn);
        }
      }
    }
    if (this.isAlpha(this.peek()) || this.peek() === "_") {
      while (this.isAlphaNumeric(this.peek()) || this.peek() === "_") {
        value += this.advance();
      }
      this.errors.addError(
        `Invalid numeric literal '${value}'`,
        ErrorCode.INVALID_NUMBER,
        this.makeLocation(startLine, startColumn, this.line, this.column)
      );
    }
    return this.makeTokenAt("NUMBER", "NUMBER_LITERAL", value, startLine, startColumn);
  }
  identifier(startLine, startColumn, firstChar) {
    let value = firstChar;
    while (this.isAlphaNumeric(this.peek()) || this.peek() === "_") {
      value += this.advance();
    }
    const keyword = KEYWORDS.get(value);
    if (keyword) {
      if (value === "true") {
        return this.makeTokenAt("BOOLEAN", "TRUE", value, startLine, startColumn);
      }
      if (value === "false") {
        return this.makeTokenAt("BOOLEAN", "FALSE", value, startLine, startColumn);
      }
      return this.makeTokenAt("KEYWORD", keyword, value, startLine, startColumn);
    }
    return this.makeTokenAt("IDENTIFIER", "IDENTIFIER", value, startLine, startColumn);
  }
  // Helper methods
  isAtEnd() {
    return this.pos >= this.source.length;
  }
  advance() {
    const c = this.source[this.pos] ?? "";
    this.pos++;
    this.column++;
    return c;
  }
  peek() {
    if (this.isAtEnd()) return "\0";
    return this.source[this.pos] ?? "\0";
  }
  peekNext() {
    if (this.pos + 1 >= this.source.length) return "\0";
    return this.source[this.pos + 1] ?? "\0";
  }
  peekWord() {
    let word = "";
    let pos = this.pos;
    while (pos < this.source.length && (this.isAlphaNumeric(this.source[pos] ?? "") || this.source[pos] === "_")) {
      word += this.source[pos];
      pos++;
    }
    return word;
  }
  isWhitespace(c) {
    return c === " " || c === "	";
  }
  skipWhitespace() {
    while (this.isWhitespace(this.peek())) {
      this.advance();
    }
  }
  isDigit(c) {
    return c >= "0" && c <= "9";
  }
  isAlpha(c) {
    return c >= "a" && c <= "z" || c >= "A" && c <= "Z" || c === "_";
  }
  isAlphaNumeric(c) {
    return this.isAlpha(c) || this.isDigit(c);
  }
  makeLocation(startLine, startColumn, endLine, endColumn) {
    return {
      file: this.filename,
      line: startLine,
      column: startColumn,
      endLine,
      endColumn
    };
  }
  makeToken(type, kind, value) {
    return createToken(
      type,
      kind,
      value,
      this.filename,
      this.line,
      this.column,
      this.line,
      this.column
    );
  }
  makeTokenAt(type, kind, value, startLine, startColumn) {
    return createToken(
      type,
      kind,
      value,
      this.filename,
      startLine,
      startColumn,
      this.line,
      this.column
    );
  }
};

// packages/isl/parser/src/statement-parser.ts
var StatementParser = class extends ExpressionParser {
  /** Extra `{` skipped after inner behavior annotations; matching `}` consumed at close. */
  behaviorExtraCloses = 0;
  parse(source) {
    try {
      checkParserLimits(source, this.limits);
    } catch (err) {
      if (err instanceof Error) {
        this.errors.addError(err.message, ErrorCode.UNEXPECTED_TOKEN, {
          file: this.filename,
          line: 1,
          column: 1,
          endLine: 1,
          endColumn: 1
        });
        return { success: false, errors: this.errors.getAll() };
      }
    }
    const islVersion = this.extractISLVersion(source);
    this.parseDepth = 0;
    const lexer = new Lexer(source, this.filename, this.errors);
    const { tokens } = lexer.tokenize();
    if (this.limits.enabled && tokens.length > this.limits.maxTokens) {
      this.errors.addError(
        `Token count ${tokens.length} exceeds maximum ${this.limits.maxTokens}`,
        ErrorCode.UNEXPECTED_TOKEN,
        { file: this.filename, line: 1, column: 1, endLine: 1, endColumn: 1 }
      );
      return { success: false, errors: this.errors.getAll(), tokens, islVersion };
    }
    this.tokens = tokens.filter((t) => t.type !== "COMMENT");
    this.current = 0;
    try {
      this.skipOptionalVersionPragma();
      const domain = this.parseDomain();
      resolveDeclaredOwnerRole(domain);
      return {
        success: !this.errors.hasErrors(),
        domain,
        errors: this.errors.getAll(),
        tokens,
        islVersion
      };
    } catch (e) {
      if (e instanceof Error) {
        this.errors.addError(e.message, ErrorCode.UNEXPECTED_TOKEN, this.currentLocation());
      }
      return {
        success: false,
        errors: this.errors.getAll(),
        tokens,
        islVersion
      };
    }
  }
  extractISLVersion(source) {
    const lines = source.split("\n");
    for (const line of lines) {
      const trimmed = line.trim();
      const hashMatch = trimmed.match(/^#\s*islVersion\s+["']([^"']+)["']/i);
      if (hashMatch) {
        return hashMatch[1];
      }
      const directMatch = trimmed.match(/^islVersion\s+["']([^"']+)["']/i);
      if (directMatch) {
        return directMatch[1];
      }
      if (trimmed.startsWith("domain ")) {
        break;
      }
    }
    return void 0;
  }
  skipOptionalVersionPragma() {
    const t = this.currentToken();
    if (t.type === "IDENTIFIER" && t.value === "islVersion") {
      this.advance();
      if (this.check("STRING_LITERAL")) {
        this.advance();
      }
    }
  }
  parseDomain() {
    const start = this.currentToken();
    this.checkDepth();
    try {
      this.expect("DOMAIN", "Expected 'domain'");
      const name = this.parseDottedDomainName();
      const useBraces = this.check("LBRACE");
      if (useBraces) {
        this.advance();
      }
      const domain = {
        kind: "Domain",
        name,
        version: { kind: "StringLiteral", value: "", location: name.location },
        uses: [],
        imports: [],
        types: [],
        entities: [],
        behaviors: [],
        invariants: [],
        policies: [],
        views: [],
        aggregates: [],
        queries: [],
        jobs: [],
        notifications: [],
        scenarios: [],
        chaos: [],
        // Full-stack constructs
        apis: [],
        storage: [],
        workflows: [],
        events: [],
        handlers: [],
        screens: [],
        relationships: [],
        config: void 0,
        location: start.location
      };
      const shouldContinue = () => useBraces ? !this.check("RBRACE") && !this.isAtEnd() : !this.isAtEnd();
      while (shouldContinue()) {
        try {
          this.parseDomainMember(domain);
        } catch (e) {
          if (e instanceof Error) {
            this.errors.addError(e.message, ErrorCode.UNEXPECTED_TOKEN, this.currentLocation());
          }
          this.synchronize();
        }
      }
      if (useBraces) {
        const endToken = this.expect("RBRACE", "Expected '}'");
        domain.location = mergeLocations(start.location, endToken.location);
      } else {
        const lastLocation = this.previousToken().location;
        domain.location = mergeLocations(start.location, lastLocation);
      }
      if (domain.version.value === "") {
        this.errors.addError(
          "Missing required field: version",
          ErrorCode.MISSING_VERSION,
          domain.location
        );
      }
      return domain;
    } finally {
      this.decrementDepth();
    }
  }
  /**
   * Parse a (possibly dotted) domain name like `Auth.Session` and collapse it
   * to one Identifier whose `name` is the full dotted string. Keeps the AST
   * `Domain.name: Identifier` contract while accepting namespaced domains.
   */
  parseDottedDomainName() {
    const first = this.parseIdentifier();
    let name = first.name;
    let lastLoc = first.location;
    while (this.check("DOT")) {
      this.advance();
      const seg = this.parseIdentifier();
      name += "." + seg.name;
      lastLoc = seg.location;
    }
    return {
      kind: "Identifier",
      name,
      location: mergeLocations(first.location, lastLoc)
    };
  }
  parseDomainMember(domain) {
    const token = this.currentToken();
    switch (token.kind) {
      case "VERSION":
        domain.version = this.parseVersionField();
        break;
      case "OWNER":
        domain.owner = this.parseOwnerField();
        break;
      case "DESCRIPTION":
        domain.description = this.parseDescriptionField();
        break;
      case "USE":
        domain.uses.push(this.parseUseStatement());
        break;
      case "IMPORTS":
        domain.imports.push(...this.parseImports());
        break;
      case "TYPE":
        domain.types.push(this.parseTypeDeclaration());
        break;
      case "ENUM":
        domain.types.push(this.parseEnumDeclaration());
        break;
      case "ENTITY":
        domain.entities.push(this.parseEntity());
        break;
      case "BEHAVIOR":
        domain.behaviors.push(this.parseBehavior());
        break;
      case "INVARIANTS":
        domain.invariants.push(this.parseInvariantBlock());
        break;
      case "POLICY":
        domain.policies.push(this.parsePolicy());
        break;
      case "VIEW":
        domain.views.push(this.parseView());
        break;
      case "QUERY":
        (domain.queries ??= []).push(this.parseQuery());
        break;
      case "SCENARIOS":
        domain.scenarios.push(this.parseScenarioBlock());
        break;
      case "SCENARIO":
        domain.scenarios.push(this.parseStandaloneScenario());
        break;
      case "CHAOS":
        domain.chaos.push(this.parseChaosBlock());
        break;
      // Full-stack constructs
      case "API":
        domain.apis.push(this.parseApiBlock());
        break;
      case "STORAGE":
        domain.storage.push(this.parseStorageDecl());
        break;
      case "WORKFLOW":
        domain.workflows.push(this.parseWorkflowDecl());
        break;
      case "EVENT":
        domain.events.push(this.parseEventDecl());
        break;
      case "HANDLER":
        domain.handlers.push(this.parseHandlerDecl());
        break;
      case "SCREEN":
        domain.screens.push(this.parseScreenDecl());
        break;
      case "CONFIG":
        domain.config = this.parseConfigBlock();
        break;
      case "AUTH": {
        const decl = this.parseAuthDecl();
        if (domain.auth) domain.auth.providers.push(...decl.providers);
        else domain.auth = decl;
        break;
      }
      default:
        if (token.type === "IDENTIFIER" && token.value === "import") {
          domain.imports.push(this.parseSingularImport());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "aggregate") {
          (domain.aggregates ??= []).push(this.parseAggregate());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "design" && this.tokens[this.current + 2]?.kind === "LBRACE") {
          (domain.designs ??= []).push(this.parseDesignDecl());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "query") {
          (domain.queries ??= []).push(this.parseQuery());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "job") {
          (domain.jobs ??= []).push(this.parseJob());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "notification") {
          (domain.notifications ??= []).push(this.parseNotification());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "roles" && this.peekNextToken()?.kind === "LBRACE") {
          const decl = this.parseRolesDecl();
          if (domain.roles) domain.roles.roles.push(...decl.roles);
          else domain.roles = decl;
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "integrations" && this.peekNextToken()?.kind === "LBRACE") {
          const decl = this.parseIntegrationsDecl();
          if (domain.integrations) domain.integrations.services.push(...decl.services);
          else domain.integrations = decl;
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "relationship" && this.peekNextToken()?.kind === "IDENTIFIER") {
          (domain.relationships ??= []).push(this.parseRelationshipDecl());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "ledger" && this.peekNextToken()?.kind === "IDENTIFIER") {
          (domain.ledgers ??= []).push(this.parseLedger());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "title" && this.peekNextToken()?.kind === "COLON") {
          this.advance();
          this.match("COLON");
          domain.title = this.parseStringLiteral();
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "tenancy" && this.peekNextToken()?.kind === "COLON") {
          domain.tenancy = this.parseTenancyField();
          break;
        }
        throw unexpectedToken(token, "domain member");
    }
  }
  /** Parse singular import: import Identifier from "path" */
  parseSingularImport() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("FROM", "Expected 'from'");
    const from = this.parseStringLiteral();
    return {
      kind: "Import",
      items: [{ kind: "ImportItem", name, alias: void 0, location: name.location }],
      from,
      location: mergeLocations(start.location, from.location)
    };
  }
  parseVersionField() {
    this.advance();
    this.match("COLON");
    return this.parseStringLiteral();
  }
  parseOwnerField() {
    this.advance();
    this.match("COLON");
    return this.parseStringLiteral();
  }
  // ============================================================================
  // USE STATEMENTS
  // ============================================================================
  isIdentifierLike(token) {
    return token?.type === "IDENTIFIER" || token?.type === "KEYWORD";
  }
  parseUseStatement() {
    const start = this.advance();
    let importModule;
    if (this.check("STRING_LITERAL")) {
      importModule = this.parseStringLiteral();
    } else {
      const first = this.parseIdentifier();
      let name = first.name;
      let endLoc = first.location;
      while (this.check("MINUS") && this.isIdentifierLike(this.peekNextToken())) {
        this.advance();
        const next = this.parseIdentifier();
        name += "-" + next.name;
        endLoc = next.location;
      }
      importModule = {
        kind: "Identifier",
        name,
        location: mergeLocations(first.location, endLoc)
      };
    }
    let version;
    if (this.match("AT")) {
      version = this.parseStringLiteral();
    }
    let alias;
    if (this.match("AS")) {
      alias = this.parseIdentifier();
    }
    const end = alias ?? version ?? importModule;
    return {
      kind: "UseStatement",
      module: importModule,
      version,
      alias,
      location: mergeLocations(start.location, end.location)
    };
  }
  // ============================================================================
  // IMPORTS
  // ============================================================================
  parseImports() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    if (this.check("LBRACE")) {
      const grouped = [];
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        grouped.push(this.parseImportEntry());
        this.match("COMMA");
      }
      this.expect("RBRACE", "Expected '}'");
      return grouped;
    }
    const firstItem = this.parseImportItem();
    if (this.check("FROM")) {
      const imports = [];
      this.advance();
      const from2 = this.parseStringLiteral();
      imports.push({
        kind: "Import",
        items: [firstItem],
        from: from2,
        location: mergeLocations(firstItem.location, from2.location)
      });
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        this.match("COMMA");
        if (this.check("RBRACE")) break;
        const item = this.parseImportItem();
        this.expect("FROM", "Expected 'from'");
        const nextFrom = this.parseStringLiteral();
        imports.push({
          kind: "Import",
          items: [item],
          from: nextFrom,
          location: mergeLocations(item.location, nextFrom.location)
        });
      }
      this.expect("RBRACE", "Expected '}'");
      return imports;
    }
    const items = [firstItem];
    while (this.match("COMMA") && !this.check("RBRACE")) {
      items.push(this.parseImportItem());
    }
    this.expect("RBRACE", "Expected '}'");
    this.expect("FROM", "Expected 'from'");
    const from = this.parseStringLiteral();
    return [
      {
        kind: "Import",
        items,
        from,
        location: mergeLocations(firstItem.location, from.location)
      }
    ];
  }
  /**
   * One import entry: an item list — braced (`{ A, B }`) or bare (`A, B`) —
   * followed by `from "path"`. Used for the grouped `imports { … }` block form.
   */
  parseImportEntry() {
    const start = this.currentToken();
    const items = [];
    const hasBraces = this.match("LBRACE");
    if (hasBraces) {
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        items.push(this.parseImportItem());
        this.match("COMMA");
      }
      this.expect("RBRACE", "Expected '}'");
    } else {
      const item = this.parseImportItem();
      items.push(item);
      while (this.match("COMMA")) {
        if (this.check("FROM")) break;
        items.push(this.parseImportItem());
      }
    }
    this.expect("FROM", "Expected 'from'");
    const from = this.parseStringLiteral();
    return {
      kind: "Import",
      items,
      from,
      location: mergeLocations(start.location, from.location)
    };
  }
  parseImportItem() {
    const name = this.parseIdentifier();
    let alias;
    if (this.match("AS")) {
      alias = this.parseIdentifier();
    }
    return {
      kind: "ImportItem",
      name,
      alias,
      location: alias ? mergeLocations(name.location, alias.location) : name.location
    };
  }
  // ============================================================================
  // TYPE DECLARATIONS
  // ============================================================================
  parseTypeDeclaration() {
    const start = this.advance();
    const name = this.parseIdentifier();
    if (!this.check("LBRACE")) {
      this.expect("ASSIGN", "Expected '='");
    }
    const definition = this.parseTypeDefinition();
    const bracketAnnotations = this.parseAnnotations();
    const inlineAnnotations = this.parseInlineAnnotations();
    const annotations = bracketAnnotations.length > 0 ? bracketAnnotations : inlineAnnotations;
    return {
      kind: "TypeDeclaration",
      name,
      definition,
      annotations,
      location: mergeLocations(start.location, definition.location)
    };
  }
  /** Parse zero or more @name or @name(expr) annotations (e.g. @format("email")). */
  parseInlineAnnotations() {
    const annotations = [];
    while (this.check("AT")) {
      this.advance();
      const name = this.parseIdentifier();
      let value;
      if (this.match("LPAREN")) {
        value = this.parseExpression();
        this.expect("RPAREN", "Expected ')'");
      }
      annotations.push({
        kind: "Annotation",
        name,
        value,
        location: value ? mergeLocations(name.location, value.location) : name.location
      });
    }
    return annotations;
  }
  parseEnumDeclaration() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const variants = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      variants.push(this.parseEnumVariant());
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    const enumType = {
      kind: "EnumType",
      variants,
      location: mergeLocations(start.location, end.location)
    };
    return {
      kind: "TypeDeclaration",
      name,
      definition: enumType,
      annotations: [],
      location: enumType.location
    };
  }
  parseEnumVariant() {
    const name = this.parseIdentifier();
    let value;
    if (this.match("ASSIGN")) {
      value = this.parseLiteral();
    }
    return {
      kind: "EnumVariant",
      name,
      value,
      location: value ? mergeLocations(name.location, value.location) : name.location
    };
  }
  parseTypeDefinition() {
    if (this.check("PIPE")) {
      return this.parseUnionType();
    }
    const first = this.parsePostfixType();
    if (!this.check("PIPE")) {
      return first;
    }
    const variants = [this.typeToUnionVariant(first)];
    while (this.match("PIPE")) {
      variants.push(this.parseUnionArm());
    }
    return {
      kind: "UnionType",
      variants,
      location: mergeLocations(variants[0].location, variants[variants.length - 1].location)
    };
  }
  /**
   * One arm of a union: either `VariantName { field: Type, ... }` or any postfix type (String | List<...>).
   */
  parseUnionArm() {
    const cur = this.currentToken();
    const next = this.peekNextToken();
    const canBeNamedVariant = (cur.type === "IDENTIFIER" || cur.type === "KEYWORD") && next?.kind === "LBRACE" && cur.value !== "List" && cur.value !== "Map" && !isPrimitiveType(cur.value);
    if (canBeNamedVariant) {
      const name = this.parseIdentifier();
      this.expect("LBRACE", "Expected '{'");
      const fields = [];
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        fields.push(this.parseField());
        this.match("COMMA");
      }
      const end = this.expect("RBRACE", "Expected '}'");
      const struct = {
        kind: "StructType",
        fields,
        location: mergeLocations(name.location, end.location)
      };
      return {
        kind: "UnionVariant",
        name,
        fields,
        memberType: struct,
        location: struct.location
      };
    }
    return this.typeToUnionVariant(this.parsePostfixType());
  }
  /** Parse struct, collection, primitive/ref, then optional `?` and/or constraint `{ ... }`. */
  parsePostfixType() {
    if (this.check("LBRACE")) {
      return this.parseStructType();
    }
    if (this.check("STRING_LITERAL")) {
      const lit = this.advance();
      return {
        kind: "ReferenceType",
        name: {
          kind: "QualifiedName",
          parts: [{ kind: "Identifier", name: lit.value, location: lit.location }],
          location: lit.location
        },
        location: lit.location
      };
    }
    let baseType;
    const token = this.currentToken();
    if (token.kind === "LPAREN") {
      this.advance();
      while (!this.check("RPAREN") && !this.isAtEnd()) {
        this.parseTypeDefinition();
        if (!this.match("COMMA")) break;
      }
      this.expect("RPAREN", "Expected ')'");
      this.expect("ARROW", "Expected '->'");
      const ret = this.parseTypeDefinition();
      baseType = {
        kind: "ReferenceType",
        name: {
          kind: "QualifiedName",
          parts: [{ kind: "Identifier", name: "Function", location: token.location }],
          location: token.location
        },
        location: mergeLocations(token.location, ret.location)
      };
    } else if (token.kind === "LIST") {
      baseType = this.parseListType();
    } else if (token.kind === "MAP") {
      baseType = this.parseMapType();
    } else {
      baseType = this.parseBaseType();
    }
    while (this.check("LBRACKET") && this.peekNextToken()?.kind === "RBRACKET") {
      this.advance();
      const close = this.advance();
      baseType = {
        kind: "ListType",
        element: baseType,
        location: mergeLocations(baseType.location, close.location)
      };
    }
    if (this.check("QUESTION")) {
      this.advance();
      baseType = {
        kind: "OptionalType",
        inner: baseType,
        location: baseType.location
      };
    }
    if (this.check("LBRACE")) {
      return this.parseConstrainedType(baseType);
    }
    return baseType;
  }
  typeToUnionVariant(t) {
    const name = this.syntheticUnionVariantName(t);
    const fields = t.kind === "StructType" ? t.fields : [];
    return {
      kind: "UnionVariant",
      name,
      fields,
      memberType: t,
      location: t.location
    };
  }
  syntheticUnionVariantName(t) {
    switch (t.kind) {
      case "PrimitiveType":
        return { kind: "Identifier", name: t.name, location: t.location };
      case "ReferenceType": {
        const p0 = t.name.parts[0];
        return p0 ?? { kind: "Identifier", name: "unknown", location: t.location };
      }
      case "StructType":
        return { kind: "Identifier", name: "_", location: t.location };
      default:
        return { kind: "Identifier", name: "_", location: t.location };
    }
  }
  parseBaseType() {
    const token = this.currentToken();
    if (isPrimitiveType(token.value)) {
      this.advance();
      return {
        kind: "PrimitiveType",
        name: token.value,
        location: token.location
      };
    }
    const name = this.parseQualifiedName();
    if (this.check("LT")) {
      this.advance();
      while (true) {
        this.parseTypeDefinition();
        if (this.match("COMMA")) continue;
        break;
      }
      this.expect("GT", "Expected '>'");
    }
    return {
      kind: "ReferenceType",
      name,
      location: name.location
    };
  }
  parseListType() {
    const start = this.advance();
    this.expect("LT", "Expected '<'");
    const element = this.parseTypeDefinition();
    const end = this.expect("GT", "Expected '>'");
    return {
      kind: "ListType",
      element,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseMapType() {
    const start = this.advance();
    this.expect("LT", "Expected '<'");
    const key = this.parseTypeDefinition();
    this.expect("COMMA", "Expected ','");
    const value = this.parseTypeDefinition();
    const end = this.expect("GT", "Expected '>'");
    return {
      kind: "MapType",
      key,
      value,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseStructType() {
    const start = this.expect("LBRACE", "Expected '{'");
    const fields = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.check("INVARIANTS")) {
        this.parseEntityInvariants();
        this.match("COMMA");
        continue;
      }
      fields.push(this.parseField());
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "StructType",
      fields,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseUnionType() {
    const start = this.currentToken();
    const variants = [];
    while (this.match("PIPE")) {
      variants.push(this.parseUnionArm());
    }
    if (variants.length === 0) {
      this.errors.addError("Expected type after '|'", ErrorCode.UNEXPECTED_TOKEN, start.location);
      return {
        kind: "UnionType",
        variants: [],
        location: start.location
      };
    }
    return {
      kind: "UnionType",
      variants,
      location: mergeLocations(start.location, variants[variants.length - 1].location)
    };
  }
  parseConstrainedType(base) {
    this.expect("LBRACE", "Expected '{'");
    const constraints = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      constraints.push(this.parseConstraint());
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ConstrainedType",
      base,
      constraints,
      location: mergeLocations(base.location, end.location)
    };
  }
  parseConstraint() {
    const name = this.parseIdentifier();
    if (this.check("COLON")) {
      this.advance();
      const value2 = this.parseExpression();
      return {
        kind: "Constraint",
        name: name.name,
        value: value2,
        location: mergeLocations(name.location, value2.location)
      };
    }
    const opTok = this.currentToken();
    this.advance();
    const rhs = this.parseExpression();
    const value = {
      kind: "BinaryExpr",
      operator: opTok.value,
      left: { kind: "Identifier", name: name.name, location: name.location },
      right: rhs,
      location: mergeLocations(name.location, rhs.location)
    };
    return {
      kind: "Constraint",
      name: name.name,
      value,
      location: mergeLocations(name.location, rhs.location)
    };
  }
  // ============================================================================
  // ENTITIES
  // ============================================================================
  /**
   * Skip an optional generic type-parameter list `<T>` / `<K, V>` after a
   * declaration name. The params are parsed and discarded (the MVP type system
   * is monomorphic), so `entity QueueItem<T> { ... }` is accepted structurally.
   */
  skipOptionalTypeParams() {
    if (!this.check("LT")) return;
    this.advance();
    let depth = 1;
    while (depth > 0 && !this.isAtEnd()) {
      if (this.check("LT")) depth++;
      else if (this.check("GT")) depth--;
      this.advance();
    }
  }
  parseEntity() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.skipOptionalTypeParams();
    const annotations = this.parseAnnotations();
    this.expect("LBRACE", "Expected '{'");
    const fields = [];
    const invariants = [];
    let lifecycle;
    let permissions;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.check("INVARIANTS")) {
        invariants.push(...this.parseEntityInvariants());
      } else if (this.check("LIFECYCLE")) {
        lifecycle = this.parseLifecycle();
      } else if (
        // Entity-level RBAC `permissions { read: …, write: …, delete: … }`.
        // Dispatched on the identifier value followed by `{` — additive, so a
        // field literally named `permissions` (with a `:` type) is unaffected.
        this.currentToken().type === "IDENTIFIER" && this.currentToken().value === "permissions" && this.peekNextToken()?.kind === "LBRACE"
      ) {
        permissions = this.parseEntityPermissions();
      } else {
        fields.push(this.parseField());
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "Entity",
      name,
      annotations,
      fields,
      invariants,
      lifecycle,
      permissions,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a domain-level `roles { admin, manager, clerk }` block. Comma- and/or
   * newline-separated identifiers. Strictly additive sugar; the role names become
   * the closed RBAC set used by per-role RLS lowering and the per-role proof.
   */
  parseRolesDecl() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const roles = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const name = this.parseIdentifier();
      roles.push({ kind: "RoleDecl", name, location: name.location });
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "RolesDecl",
      roles,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a domain-level `auth { google, github }` block — a brace list of
   * OAuth provider identifiers (comma or newline separated). Strictly additive
   * sugar; each provider lowers to its `oauth-<name>` recipe at codegen time.
   */
  parseAuthDecl() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const providers = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const name = this.parseIdentifier();
      providers.push({ kind: "ProviderDecl", name, location: name.location });
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "AuthDecl",
      providers,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a domain-level `integrations { posthog }` block — a brace list of
   * third-party service identifiers, optionally with a configuration body:
   *
   *   QuickBooks {
   *     type: accounting
   *     direction: inbound
   *     capability: "payment event"
   *     requires { endpoint_url, signing_secret }
   *     event: "invoice.paid"
   *   }
   *
   * Name-only members remain valid. Strictly additive.
   */
  parseIntegrationsDecl() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const services = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const name = this.parseIdentifier();
      if (this.check("LBRACE")) {
        services.push(this.parseProviderBody(name));
      } else {
        services.push({ kind: "ProviderDecl", name, location: name.location });
      }
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "IntegrationsDecl",
      services,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseProviderBody(name) {
    this.expect("LBRACE", "Expected '{'");
    let type;
    let direction;
    let capability;
    let requires;
    let event;
    let action;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.parseIdentifier();
      this.expect("COLON", "Expected ':'");
      if (key.name === "type") {
        type = this.parseIdentifier();
      } else if (key.name === "direction") {
        direction = this.parseIdentifier();
      } else if (key.name === "capability") {
        capability = this.parseStringLiteral();
      } else if (key.name === "requires") {
        requires = this.parseIdentifierSet();
      } else if (key.name === "event") {
        event = this.parseStringLiteral();
      } else if (key.name === "action") {
        action = this.parseIdentifier();
      } else {
        this.parseExpression();
      }
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ProviderDecl",
      name,
      ...type === void 0 ? {} : { type },
      ...direction === void 0 ? {} : { direction },
      ...capability === void 0 ? {} : { capability },
      ...requires === void 0 || requires.length === 0 ? {} : { requires },
      ...event === void 0 ? {} : { event },
      ...action === void 0 ? {} : { action },
      location: mergeLocations(name.location, end.location)
    };
  }
  /** `{ a, b }` or `[a, b]` identifier sets. */
  parseIdentifierSet() {
    const items = [];
    const opening = this.check("LBRACE") ? "LBRACE" : this.check("LBRACKET") ? "LBRACKET" : void 0;
    if (opening === void 0) {
      items.push(this.parseIdentifier());
      return items;
    }
    this.advance();
    const closing = opening === "LBRACE" ? "RBRACE" : "RBRACKET";
    while (!this.check(closing) && !this.isAtEnd()) {
      items.push(this.parseIdentifier());
      this.match("COMMA");
    }
    this.expect(closing, opening === "LBRACE" ? "Expected '}'" : "Expected ']'");
    return items;
  }
  /**
   * `relationship name { source: A  target: B  cardinality: many_to_many }`
   */
  parseRelationshipDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let source;
    let target;
    let cardinality = "many_to_many";
    let optional = false;
    let sourceField;
    let targetField;
    let associationEntity;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.parseIdentifier();
      this.expect("COLON", "Expected ':'");
      if (key.name === "source") source = this.parseIdentifier();
      else if (key.name === "target") target = this.parseIdentifier();
      else if (key.name === "cardinality") {
        const value = this.parseIdentifier();
        if (value.name === "one_to_one" || value.name === "one_to_many" || value.name === "many_to_one" || value.name === "many_to_many") {
          cardinality = value.name;
        }
      } else if (key.name === "optional") {
        const value = this.advance();
        optional = value.value === "true" || value.kind === "TRUE";
      } else if (key.name === "source_field" || key.name === "sourceField") {
        sourceField = this.parseIdentifier();
      } else if (key.name === "target_field" || key.name === "targetField") {
        targetField = this.parseIdentifier();
      } else if (key.name === "association" || key.name === "association_entity" || key.name === "associationEntity") {
        associationEntity = this.parseIdentifier();
      } else {
        this.parseExpression();
      }
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (source === void 0 || target === void 0) {
      throw unexpectedToken(this.previousToken(), "relationship source and target");
    }
    return {
      kind: "RelationshipDecl",
      name,
      source,
      target,
      cardinality,
      optional,
      ...sourceField === void 0 ? {} : { sourceField },
      ...targetField === void 0 ? {} : { targetField },
      ...associationEntity === void 0 ? {} : { associationEntity },
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse an entity-level `permissions { read: <roleExpr>, write: …, delete: … }`
   * block. Each key is one of read|write|delete; each RHS is a `|`-separated role
   * expression over declared role names plus the literal `owner`. Lowers to
   * per-role RESTRICTIVE RLS + per-action server-action role guards.
   */
  parseEntityPermissions() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const rules = [];
    const VALID = /* @__PURE__ */ new Set(["read", "write", "delete"]);
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const keyTok = this.parseIdentifier();
      const action = keyTok.name;
      if (!VALID.has(action)) {
        throw unexpectedToken(this.previousToken(), "permission action (read|write|delete)");
      }
      this.expect("COLON", "Expected ':'");
      const allow = this.parseRoleExpr();
      rules.push({
        kind: "PermissionRule",
        action,
        allow,
        location: mergeLocations(keyTok.location, allow.location)
      });
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "PermissionsBlock",
      rules,
      location: mergeLocations(start.location, end.location)
    };
  }
  /** Parse `admin | owner | tenant | related(buyerId) | none`. */
  parseRoleExpr() {
    const roles = [];
    const related = [];
    let owner = false;
    let tenant = false;
    let none = false;
    const first = this.parseRoleExprTerm(roles, related, {
      setOwner: (isOwner) => {
        if (isOwner) owner = true;
      },
      setTenant: (isTenant) => {
        if (isTenant) tenant = true;
      },
      setNone: (isNone) => {
        if (isNone) none = true;
      }
    });
    let lastLoc = first;
    while (this.match("PIPE")) {
      lastLoc = this.parseRoleExprTerm(roles, related, {
        setOwner: (isOwner) => {
          if (isOwner) owner = true;
        },
        setTenant: (isTenant) => {
          if (isTenant) tenant = true;
        },
        setNone: (isNone) => {
          if (isNone) none = true;
        }
      });
    }
    return {
      kind: "RoleExpr",
      roles,
      owner,
      related: related.length > 0 ? related : void 0,
      ...tenant ? { tenant: true } : {},
      ...none ? { none: true } : {},
      location: mergeLocations(first, lastLoc)
    };
  }
  /** One RoleExpr atom. `related(` starts a counterparty; bare `related` stays a role name. */
  parseRoleExprTerm(roles, related, flags) {
    const tok = this.parseIdentifier();
    if (tok.name === "owner") {
      flags.setOwner(true);
      return tok.location;
    }
    if (tok.name === "tenant") {
      flags.setTenant(true);
      return tok.location;
    }
    if (tok.name === "none") {
      flags.setNone(true);
      return tok.location;
    }
    if (tok.name === "related" && this.check("LPAREN")) {
      this.advance();
      let field = this.parseIdentifier();
      if (this.check("DOT")) {
        this.advance();
        const column = this.parseIdentifier();
        field = { ...field, name: `${field.name}.${column.name}`, location: mergeLocations(field.location, column.location) };
      }
      this.expect("RPAREN", "Expected ')' after related(");
      related.push(field);
      return mergeLocations(tok.location, field.location);
    }
    roles.push(tok);
    return tok.location;
  }
  parseField() {
    if (this.currentToken().value === "computed" && this.peekNextToken()?.kind !== "COLON") {
      this.advance();
    }
    const name = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    const type = this.parseTypeDefinition();
    let optional = false;
    if (type.kind === "OptionalType") {
      optional = true;
    }
    const bracketAnnotations = this.parseAnnotations();
    const inlineAnnotations = this.parseInlineAnnotations();
    const annotations = bracketAnnotations.length > 0 ? bracketAnnotations : inlineAnnotations;
    let defaultValue;
    if (this.match("ASSIGN")) {
      defaultValue = this.parseExpression();
    }
    return {
      kind: "Field",
      name,
      type,
      optional,
      annotations,
      defaultValue,
      location: mergeLocations(name.location, type.location)
    };
  }
  parseAnnotations() {
    const annotations = [];
    if (!this.check("LBRACKET")) {
      return annotations;
    }
    this.advance();
    while (!this.check("RBRACKET") && !this.isAtEnd()) {
      const annotation = this.parseAnnotation();
      annotations.push(annotation);
      this.match("COMMA");
    }
    this.expect("RBRACKET", "Expected ']'");
    return annotations;
  }
  parseAnnotation() {
    const name = this.parseIdentifier();
    let value;
    if (this.match("COLON")) {
      value = this.parseExpression();
    }
    return {
      kind: "Annotation",
      name,
      value,
      location: value ? mergeLocations(name.location, value.location) : name.location
    };
  }
  parseEntityInvariants() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const invariants = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      invariants.push(this.parseBulletedExpression());
    }
    this.expect("RBRACE", "Expected '}'");
    return invariants;
  }
  parseLifecycle() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const transitions = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if ((this.currentToken().type === "IDENTIFIER" || this.currentToken().type === "KEYWORD") && this.peekNextToken()?.kind === "COLON") {
        this.advance();
        this.advance();
        this.parseExpression();
        this.match("COMMA");
        continue;
      }
      if (this.currentToken().value === "transitions" && this.peekNextToken()?.kind === "LBRACE") {
        this.advance();
        this.advance();
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          transitions.push(...this.parseLifecycleTransition());
        }
        this.expect("RBRACE", "Expected '}'");
        continue;
      }
      transitions.push(...this.parseLifecycleTransition());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "LifecycleSpec",
      transitions,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseLifecycleTransition() {
    const forbidden = this.currentToken().value === "forbid" || this.currentToken().value === "forbidden";
    if (forbidden) this.advance();
    const from = this.parseIdentifier();
    this.expect("ARROW", "Expected '->'");
    const to = this.parseIdentifier();
    const transitions = [
      {
        kind: "LifecycleTransition",
        from,
        to,
        ...forbidden ? { forbidden: true } : {},
        location: mergeLocations(from.location, to.location)
      }
    ];
    while (this.match("ARROW")) {
      const nextTo = this.parseIdentifier();
      const prevTo = transitions[transitions.length - 1]?.to;
      if (prevTo) {
        transitions.push({
          kind: "LifecycleTransition",
          from: prevTo,
          to: nextTo,
          location: mergeLocations(prevTo.location, nextTo.location)
        });
      }
    }
    return transitions;
  }
  // ============================================================================
  // BEHAVIORS
  // ============================================================================
  parseBehavior() {
    const start = this.advance();
    const name = this.parseIdentifier();
    const annotations = [];
    while (this.check("LBRACKET")) annotations.push(...this.parseAnnotations());
    this.expect("LBRACE", "Expected '{'");
    this.behaviorExtraCloses = 0;
    const behavior = {
      kind: "Behavior",
      name,
      annotations,
      input: { kind: "InputSpec", fields: [], location: name.location },
      output: {
        kind: "OutputSpec",
        success: { kind: "PrimitiveType", name: "Boolean", location: name.location },
        errors: [],
        location: name.location
      },
      preconditions: [],
      postconditions: [],
      invariants: [],
      temporal: [],
      security: [],
      compliance: [],
      location: start.location
    };
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      this.parseBehaviorMember(behavior);
    }
    const end = this.expect("RBRACE", "Expected '}'");
    while (this.behaviorExtraCloses > 0 && this.check("RBRACE")) {
      this.advance();
      this.behaviorExtraCloses--;
    }
    this.behaviorExtraCloses = 0;
    behavior.location = mergeLocations(start.location, end.location);
    return behavior;
  }
  parseBehaviorMember(behavior) {
    const token = this.currentToken();
    switch (token.kind) {
      case "DESCRIPTION":
        behavior.description = this.parseDescriptionField();
        break;
      case "ACTORS":
        behavior.actors = this.parseActors();
        break;
      case "INPUT":
        behavior.input = this.parseInput();
        break;
      case "OUTPUT":
        behavior.output = this.parseOutput();
        break;
      // Shorthand syntax: pre { }
      case "PRE":
        behavior.preconditions = this.parsePreconditions();
        break;
      // Legacy verbose syntax: preconditions { }
      case "PRECONDITIONS":
        behavior.preconditions = this.parsePreconditions();
        break;
      // Shorthand syntax: post success { }, post ErrorName { }
      case "POST":
        behavior.postconditions.push(this.parsePostShorthand());
        break;
      // Legacy verbose syntax: postconditions { success implies { } }
      case "POSTCONDITIONS":
        behavior.postconditions = this.parsePostconditions();
        break;
      case "INVARIANTS":
        behavior.invariants = this.parseInvariants();
        break;
      case "TEMPORAL":
        behavior.temporal = this.parseTemporalSpecs();
        break;
      case "SECURITY": {
        const { specs, approvalPolicy } = this.parseSecuritySpecs();
        behavior.security = specs;
        if (approvalPolicy) behavior.approvalPolicy = approvalPolicy;
        break;
      }
      case "COMPLIANCE":
        behavior.compliance = this.parseComplianceSpecs();
        break;
      case "OBSERVABILITY":
        behavior.observability = this.parseObservability();
        break;
      case "LBRACKET":
        behavior.annotations = behavior.annotations ?? [];
        behavior.annotations.push(...this.parseAnnotations());
        if (this.check("LBRACE")) {
          this.advance();
          this.behaviorExtraCloses++;
        }
        break;
      default:
        if (token.value === "precondition") {
          behavior.preconditions = this.parsePreconditions();
          break;
        }
        if (token.value === "postcondition") {
          behavior.postconditions = this.parsePostconditions();
          break;
        }
        if (token.value === "invariant") {
          behavior.invariants = this.parseInvariants();
          break;
        }
        throw unexpectedToken(token, "behavior member");
    }
  }
  parseDescriptionField() {
    this.advance();
    this.expect("COLON", "Expected ':'");
    return this.parseStringLiteral();
  }
  /**
   * `tenancy: "multi-tenant" | "single-tenant"` — domain-header soft keyword.
   * Unknown values fail-closed to "multi-tenant" (the safe default) rather than
   * throwing, so a typo never breaks a build's data isolation.
   */
  parseTenancyField() {
    this.advance();
    this.expect("COLON", "Expected ':'");
    const lit = this.parseStringLiteral();
    if (lit.value !== "single-tenant" && lit.value !== "multi-tenant") {
      this.errors.addError(
        `tenancy must be "multi-tenant" or "single-tenant", not "${lit.value}" \u2014 failing closed to multi-tenant`,
        ErrorCode.INVALID_CONSTRAINT,
        lit.location
      );
    }
    return lit.value === "single-tenant" ? "single-tenant" : "multi-tenant";
  }
  parseActors() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const actors = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      actors.push(this.parseActorSpec());
    }
    this.expect("RBRACE", "Expected '}'");
    return actors;
  }
  parseActorSpec() {
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const constraints = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.check("MUST")) {
        this.advance();
        this.expect("COLON", "Expected ':'");
      }
      constraints.push(this.parseExpression());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ActorSpec",
      name,
      constraints,
      location: mergeLocations(name.location, end.location)
    };
  }
  parseInput() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const fields = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      fields.push(this.parseField());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "InputSpec",
      fields,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseOutput() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    let success = {
      kind: "PrimitiveType",
      name: "Boolean",
      location: start.location
    };
    const errors = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.check("SUCCESS")) {
        this.advance();
        this.expect("COLON", "Expected ':'");
        success = this.parseTypeDefinition();
      } else if (this.check("ERRORS")) {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          errors.push(this.parseErrorSpec());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (this.check("PIPE")) {
        success = this.parseTypeDefinition();
      } else {
        throw unexpectedToken(this.currentToken(), "output member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "OutputSpec",
      success,
      errors,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseErrorSpec() {
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let when;
    let retriable = false;
    let retryAfter;
    let returns;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "WHEN") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        when = this.parseStringLiteral();
      } else if (token.kind === "RETRIABLE") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        retriable = this.parseBooleanLiteral().value;
      } else if (token.kind === "RETRY_AFTER") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        retryAfter = this.parseExpression();
      } else if (token.kind === "RETURNS") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        returns = this.parseTypeDefinition();
      } else if ((token.type === "IDENTIFIER" || token.type === "KEYWORD") && this.peekNextToken()?.kind === "COLON") {
        const key = token.value;
        this.advance();
        this.advance();
        const value = this.parseExpression();
        if (key === "retryAfter") retryAfter = value;
      } else {
        throw unexpectedToken(token, "error spec member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ErrorSpec",
      name,
      when,
      retriable,
      retryAfter,
      returns,
      location: mergeLocations(name.location, end.location)
    };
  }
  parsePreconditions() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const preconditions = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      preconditions.push(this.parseBulletedExpression());
    }
    this.expect("RBRACE", "Expected '}'");
    return preconditions;
  }
  /**
   * Skip optional bullet point prefix (- ) before expressions in lists.
   * This supports the shorthand syntax: `- User.exists(id)`
   * instead of just `User.exists(id)`.
   */
  skipOptionalBullet() {
    if (this.check("MINUS") && this.isObligationBulletFollower(this.peekNextToken())) {
      this.advance();
    }
  }
  /**
   * Parse ONE obligation from a `-`-bulleted list: consume the leading bullet, then parse the
   * expression with `bulletedListDepth` raised so parseAdditive won't swallow the NEXT line's
   * bullet `-` as a subtraction. This is what makes each `- expr` line its own clause instead of
   * folding `- a > 0` + `- b > 0` into a single chained expression.
   */
  parseBulletedExpression() {
    this.skipOptionalBullet();
    this.bulletedListDepth++;
    try {
      return this.parseExpression();
    } finally {
      this.bulletedListDepth--;
    }
  }
  parsePostconditions() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const blocks = [];
    const flatPredicates = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.isPostconditionGuardAhead()) {
        blocks.push(this.parsePostconditionBlock());
      } else {
        flatPredicates.push(this.parseBulletedExpression());
      }
    }
    this.expect("RBRACE", "Expected '}'");
    if (flatPredicates.length > 0) {
      blocks.push({
        kind: "PostconditionBlock",
        condition: "success",
        predicates: flatPredicates,
        location: flatPredicates[0].location
      });
    }
    return blocks;
  }
  /**
   * True if the upcoming tokens form a `<cond> implies {` or `<cond> {` guard
   * block. `implies` is optional — the reference grammar spells the entry
   * `PostconditionCondition _ ("implies" _)? "{"` (see
   * `src/grammar/isl.peggy` → `PostconditionEntry`), so `success { … }` is the
   * same clause as `success implies { … }`.
   */
  isPostconditionGuardAhead() {
    const t0 = this.currentToken();
    const nextKind = this.peekNextToken()?.kind;
    if (t0.kind === "SUCCESS" || t0.value === "success" || t0.value === "any_error") {
      return nextKind === "IMPLIES" || nextKind === "LBRACE";
    }
    if (t0.type === "IDENTIFIER" && (nextKind === "IMPLIES" || nextKind === "LBRACE")) {
      return true;
    }
    return false;
  }
  parsePostconditionBlock() {
    let condition;
    const start = this.currentToken();
    if (this.check("SUCCESS") || this.currentToken().value === "success") {
      condition = "success";
      this.advance();
    } else if (this.check("ANY") || this.currentToken().value === "any_error") {
      condition = "any_error";
      this.advance();
    } else {
      condition = this.parseIdentifier();
    }
    this.match("IMPLIES");
    this.expect("LBRACE", "Expected '{'");
    const predicates = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      predicates.push(this.parseBulletedExpression());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "PostconditionBlock",
      condition,
      predicates,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse shorthand postcondition syntax: post success { } or post ErrorName { }
   * This is the canonical syntax (preferred over verbose postconditions { success implies { } })
   */
  parsePostShorthand() {
    const start = this.advance();
    let condition;
    if (this.check("SUCCESS") || this.currentToken().value === "success") {
      condition = "success";
      this.advance();
    } else if (this.check("ANY") || this.currentToken().value === "any_error") {
      condition = "any_error";
      this.advance();
    } else if (this.currentToken().value === "failure") {
      condition = "any_error";
      this.advance();
    } else {
      condition = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const predicates = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      predicates.push(this.parseBulletedExpression());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "PostconditionBlock",
      condition,
      predicates,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseInvariants() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const invariants = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      invariants.push(this.parseBulletedExpression());
    }
    this.expect("RBRACE", "Expected '}'");
    return invariants;
  }
  parseTemporalSpecs() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const specs = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      specs.push(this.parseTemporalSpec());
    }
    this.expect("RBRACE", "Expected '}'");
    return specs;
  }
  /**
   * One `temporal { … }` line. Accepted shapes (same as the Peggy grammar):
   *
   *   response within 100ms (p99)          -> operator 'response', predicate `true`
   *   within 100ms: cache_warm             -> operator 'within', duration 100ms
   *   eventually within 5m: email_sent     -> operator 'eventually', duration 5m
   *   eventually email_sent within 5m      -> same, trailing form
   *   always x > 0 / immediately: y        -> no duration
   *
   * A `within` must be followed by a duration with a unit (ms, s, m, h, d or
   * the long forms). The old code treated a leading `within` as the operator
   * and then parsed the duration as the predicate, and parsed whatever came
   * on the next line as the predicate of `response within 100ms`.
   */
  parseTemporalSpec() {
    const start = this.currentToken();
    let operator = "eventually";
    let duration;
    let percentile;
    let predicate;
    if (this.currentToken().value === "response") {
      operator = "response";
      this.advance();
    } else if (this.check("EVENTUALLY")) {
      operator = "eventually";
      this.advance();
    } else if (this.check("ALWAYS")) {
      operator = "always";
      this.advance();
    } else if (this.check("WITHIN")) {
      operator = "within";
      this.advance();
      duration = this.parseTemporalDuration();
    } else if (this.check("NEVER")) {
      operator = "never";
      this.advance();
    } else if (this.check("IMMEDIATELY") || this.currentToken().value === "immediately") {
      operator = "immediately";
      this.advance();
    }
    if (!duration && this.check("WITHIN")) {
      this.advance();
      duration = this.parseTemporalDuration();
    }
    if (duration) percentile = this.parseTemporalPercentile();
    if (this.check("COLON")) {
      this.advance();
      predicate = this.parseExpression();
    } else if (operator === "response" || operator === "within" && this.endsTemporalLine()) {
      predicate = { kind: "BooleanLiteral", value: true, location: start.location };
    } else {
      predicate = this.parseExpression();
      if (!duration && this.check("WITHIN") && this.currentToken().location.line === predicate.location.endLine) {
        this.advance();
        duration = this.parseTemporalDuration();
        percentile = this.parseTemporalPercentile();
      }
    }
    return {
      kind: "TemporalSpec",
      operator,
      predicate,
      duration,
      percentile,
      location: mergeLocations(start.location, this.previousToken().location)
    };
  }
  /** True when the next token starts a new temporal line or closes the block. */
  endsTemporalLine() {
    if (this.check("RBRACE") || this.isAtEnd()) return true;
    return this.currentToken().location.line > this.previousToken().location.endLine;
  }
  /** Optional `(p99)` after a temporal duration. */
  parseTemporalPercentile() {
    if (!this.check("LPAREN")) return void 0;
    const next = this.peekNextToken();
    if (!next || !/^p\d+$/.test(next.value)) return void 0;
    this.advance();
    const value = parseInt(this.advance().value.slice(1), 10);
    this.expect("RPAREN", "Expected ')'");
    return value;
  }
  /**
   * A temporal duration must carry a unit. A bare number (`within 100`) is
   * refused instead of being guessed as milliseconds.
   */
  parseTemporalDuration() {
    const token = this.currentToken();
    if (token.type === "NUMBER" && !(this.peekNextToken()?.kind === "DOT")) {
      throw expectedToken("duration with a unit (ms, s, m, h, d) after 'within'", token);
    }
    if (token.type !== "NUMBER" && token.type !== "DURATION") {
      throw expectedToken("duration (e.g. 100ms, 5s, 15m, 1h, 1d) after 'within'", token);
    }
    return this.parseDurationLiteral();
  }
  parseSecuritySpecs() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const specs = [];
    let approvalPolicy;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.currentToken().value === "approval" && this.peekNextToken()?.kind === "LBRACE") {
        if (approvalPolicy) {
          throw expectedToken("at most one approval { \u2026 } block per behavior", this.currentToken());
        }
        approvalPolicy = this.parseApprovalPolicy();
        continue;
      }
      specs.push(this.parseSecuritySpec());
    }
    this.expect("RBRACE", "Expected '}'");
    return approvalPolicy ? { specs, approvalPolicy } : { specs };
  }
  parseApprovalPolicy() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{' after approval");
    let by;
    let expiresAfter;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.currentToken();
      if (key.value === "by") {
        this.advance();
        this.expect("COLON", "Expected ':' after 'by'");
        by = this.parseIdentifier();
      } else if (key.value === "expires_after") {
        this.advance();
        this.expect("COLON", "Expected ':' after 'expires_after'");
        const token = this.currentToken();
        if (token.type === "NUMBER" && this.peekNextToken()?.kind !== "DOT") {
          throw expectedToken("a duration unit after expires_after (e.g. 24.hours)", token);
        }
        if (token.type !== "NUMBER" && token.type !== "DURATION") {
          throw expectedToken("duration (e.g. 24.hours, 1d) after expires_after", token);
        }
        expiresAfter = this.parseDurationLiteral();
      } else {
        throw expectedToken("'by' or 'expires_after' in approval { \u2026 }", key);
      }
    }
    const end = this.expect("RBRACE", "Expected '}' to close approval");
    if (!by) throw expectedToken("approval { by: <role> } \u2014 the approver role is required", end);
    return {
      kind: "ApprovalPolicySpec",
      by,
      ...expiresAfter ? { expiresAfter } : {},
      location: mergeLocations(start.location, end.location)
    };
  }
  parseSecuritySpec() {
    const start = this.currentToken();
    let type = "requires";
    if (this.check("REQUIRES") || this.currentToken().value === "requires") {
      type = "requires";
      this.advance();
    } else if (this.check("RATE_LIMIT") || this.currentToken().value === "rate_limit") {
      type = "rate_limit";
      this.advance();
    } else if (this.currentToken().value === "fraud_check") {
      type = "fraud_check";
      this.advance();
    }
    const details = this.parseExpression();
    if (type === "requires" && this.check("WHEN")) {
      this.advance();
      const when = this.parseExpression();
      return {
        kind: "SecuritySpec",
        type,
        details,
        when,
        location: mergeLocations(start.location, when.location)
      };
    }
    return {
      kind: "SecuritySpec",
      type,
      details,
      location: mergeLocations(start.location, details.location)
    };
  }
  parseComplianceSpecs() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const specs = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      specs.push(this.parseComplianceSpec());
    }
    this.expect("RBRACE", "Expected '}'");
    return specs;
  }
  parseComplianceSpec() {
    const standard = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const requirements = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      requirements.push(this.parseExpression());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ComplianceSpec",
      standard,
      requirements,
      location: mergeLocations(standard.location, end.location)
    };
  }
  parseObservability() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const metrics = [];
    const traces = [];
    const logs = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "METRICS") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          metrics.push(this.parseMetricSpec());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "TRACES") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          traces.push(this.parseTraceSpec());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "LOGS") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          logs.push(this.parseLogSpec());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "observability member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ObservabilitySpec",
      metrics,
      traces,
      logs,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseMetricSpec() {
    const name = this.parseIdentifier();
    this.expect("LPAREN", "Expected '('");
    const typeToken = this.currentToken();
    let metricType = "counter";
    if (typeToken.value === "counter" || typeToken.kind === "COUNTER") {
      metricType = "counter";
    } else if (typeToken.value === "gauge" || typeToken.kind === "GAUGE") {
      metricType = "gauge";
    } else if (typeToken.value === "histogram" || typeToken.kind === "HISTOGRAM") {
      metricType = "histogram";
    }
    this.advance();
    this.expect("RPAREN", "Expected ')'");
    const labels = [];
    if (this.check("BY") || this.currentToken().value === "by") {
      this.advance();
      this.expect("LBRACKET", "Expected '['");
      while (!this.check("RBRACKET") && !this.isAtEnd()) {
        labels.push(this.parseIdentifier());
        this.match("COMMA");
      }
      this.expect("RBRACKET", "Expected ']'");
    }
    return {
      kind: "MetricSpec",
      name,
      type: metricType,
      labels,
      location: name.location
    };
  }
  parseTraceSpec() {
    if (this.check("SPAN") || this.currentToken().value === "span") {
      this.advance();
    }
    const name = this.parseStringLiteral();
    return {
      kind: "TraceSpec",
      name,
      location: name.location
    };
  }
  parseLogSpec() {
    let condition = "always";
    let level = "info";
    const include = [];
    const exclude = [];
    if (this.check("ON") || this.currentToken().value === "on") {
      this.advance();
      const condToken = this.currentToken().value;
      if (condToken === "success") {
        condition = "success";
      } else if (condToken === "error") {
        condition = "error";
      }
      this.advance();
    }
    this.expect("COLON", "Expected ':'");
    while (!this.check("ON") && !this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "LEVEL" || token.value === "level") {
        this.advance();
        const levelToken = this.currentToken().value;
        if (["debug", "info", "warn", "error"].includes(levelToken)) {
          level = levelToken;
          this.advance();
        }
      } else if (token.kind === "INCLUDE" || token.value === "include") {
        this.advance();
        this.expect("LBRACKET", "Expected '['");
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          include.push(this.parseIdentifier());
          this.match("COMMA");
        }
        this.expect("RBRACKET", "Expected ']'");
      } else if (token.kind === "EXCLUDE" || token.value === "exclude") {
        this.advance();
        this.expect("LBRACKET", "Expected '['");
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          exclude.push(this.parseIdentifier());
          this.match("COMMA");
        }
        this.expect("RBRACKET", "Expected ']'");
      } else if (token.kind === "COMMA") {
        this.advance();
      } else {
        break;
      }
    }
    return {
      kind: "LogSpec",
      condition,
      level,
      include,
      exclude,
      location: this.currentLocation()
    };
  }
  // ============================================================================
  // INVARIANTS, POLICIES, VIEWS
  // ============================================================================
  parseInvariantBlock() {
    const start = this.advance();
    const name = this.check("LBRACE") ? { kind: "Identifier", name: "", location: start.location } : this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let description;
    let scope = "global";
    const predicates = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION") {
        description = this.parseDescriptionField();
      } else if (token.kind === "SCOPE") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        const scopeToken = this.currentToken().value;
        if (scopeToken === "global" || scopeToken === "transaction") {
          scope = scopeToken;
        }
        this.advance();
      } else if (token.kind === "ALWAYS" || token.value === "always") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          predicates.push(this.parseBulletedExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        predicates.push(this.parseBulletedExpression());
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "InvariantBlock",
      name,
      description,
      scope,
      predicates,
      location: mergeLocations(start.location, end.location)
    };
  }
  parsePolicy() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const appliesTo = {
      kind: "PolicyTarget",
      target: "all",
      location: name.location
    };
    const rules = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "APPLIES_TO" || token.value === "applies_to") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        if (this.currentToken().value === "all") {
          this.advance();
          if (this.currentToken().value === "behaviors") {
            this.advance();
          }
        } else {
          const targets = [];
          while (!this.check("RULES") && !this.check("RBRACE") && !this.isAtEnd()) {
            targets.push(this.parseIdentifier());
            this.match("COMMA");
          }
          appliesTo.target = targets;
        }
      } else if (token.kind === "RULES" || token.value === "rules") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          rules.push(this.parsePolicyRule());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "policy member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "Policy",
      name,
      appliesTo,
      rules,
      location: mergeLocations(start.location, end.location)
    };
  }
  parsePolicyRule() {
    const start = this.currentToken();
    let condition;
    if (this.check("DEFAULT") || this.currentToken().value === "default") {
      this.advance();
    } else {
      condition = this.parseExpression();
    }
    this.expect("COLON", "Expected ':'");
    const action = this.parseExpression();
    return {
      kind: "PolicyRule",
      condition,
      action,
      location: mergeLocations(start.location, action.location)
    };
  }
  parseView() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    const fields = [];
    let consistency = {
      kind: "ConsistencySpec",
      mode: "eventual",
      location: name.location
    };
    let cache;
    let display;
    let description;
    let params;
    let filter;
    let sort;
    let limit;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.value === "display" || token.value === "ui") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        display = this.parseStringLiteral().value;
      } else if (token.value === "description") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        description = this.parseStringLiteral().value;
      } else if (token.value === "params") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        params = [];
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          const pname = this.parseIdentifier();
          this.expect("COLON", "Expected ':'");
          const ptype = this.parseIdentifier();
          let required = true;
          if (this.check("QUESTION")) {
            this.advance();
            required = false;
          }
          params.push({
            kind: "ViewParam",
            name: pname,
            type: ptype,
            required,
            location: mergeLocations(pname.location, ptype.location)
          });
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.value === "filter") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        filter = this.parseExpression();
      } else if (token.value === "sort") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        sort = [];
        do {
          if (sort.length > 0) this.advance();
          const field = this.parseIdentifier();
          let direction = "asc";
          const dir = this.currentToken();
          if (dir.value === "asc" || dir.value === "desc") {
            this.advance();
            direction = dir.value;
          }
          sort.push({ kind: "ViewSort", field, direction, location: field.location });
        } while (this.check("COMMA"));
      } else if (token.value === "limit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        limit = this.parseExpression();
      } else if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        const entityName = this.parseQualifiedName();
        forEntity = {
          kind: "ReferenceType",
          name: entityName,
          location: entityName.location
        };
      } else if (token.kind === "FIELDS" || token.value === "fields") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          fields.push(this.parseViewField());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "CONSISTENCY" || token.value === "consistency") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        consistency = this.parseConsistencySpec();
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "CACHE" || token.value === "cache") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        cache = this.parseCacheSpec();
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "view member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "View",
      name,
      forEntity: forEntity ?? {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [], location: name.location },
        location: name.location
      },
      fields,
      consistency,
      cache,
      display,
      ...description !== void 0 ? { description } : {},
      ...params !== void 0 ? { params } : {},
      ...filter !== void 0 ? { filter } : {},
      ...sort !== void 0 ? { sort } : {},
      ...limit !== void 0 ? { limit } : {},
      location: mergeLocations(start.location, end.location)
    };
  }
  parseViewField() {
    const name = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    const type = this.parseTypeDefinition();
    this.expect("ASSIGN", "Expected '='");
    const computation = this.parseExpression();
    return {
      kind: "ViewField",
      name,
      type,
      computation,
      location: mergeLocations(name.location, computation.location)
    };
  }
  // ============================================================================
  // AGGREGATES (first-class data-aggregate construct)
  // ============================================================================
  /**
   * Parse a first-class aggregate declaration:
   *
   *   aggregate <Name> {
   *     for: <Entity>
   *     measure: count | sum(<field>) | avg(<field>) | min(<field>) | max(<field>) [, ...]
   *     group_by: <field>?
   *     filter: <expr>?
   *   }
   *
   * `aggregate`, `measure`, `group_by` and `filter` are NOT reserved keywords — this
   * member is reached only via the identifier-valued dispatch in parseDomainMember,
   * so the grammar stays strictly additive.
   */
  parseAggregate() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    const measures = [];
    let groupBy;
    let filter;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        const entityName = this.parseQualifiedName();
        forEntity = {
          kind: "ReferenceType",
          name: entityName,
          location: entityName.location
        };
      } else if (token.value === "measure" || token.value === "measures") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        measures.push(this.parseAggregateMeasure());
        while (this.match("COMMA")) {
          if (this.check("RBRACE")) break;
          measures.push(this.parseAggregateMeasure());
        }
      } else if (token.value === "group_by") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        groupBy = this.parseIdentifier();
      } else if (token.value === "filter") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        filter = this.parseExpression();
      } else {
        throw unexpectedToken(token, "aggregate member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (measures.length === 0) {
      this.errors.addError(
        `Aggregate '${name.name}' requires at least one measure`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "Aggregate",
      name,
      forEntity: forEntity ?? {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [], location: name.location },
        location: name.location
      },
      measures,
      groupBy,
      filter,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseForEntityRef() {
    const entityName = this.parseQualifiedName();
    return {
      kind: "ReferenceType",
      name: entityName,
      location: entityName.location
    };
  }
  /**
   * query Name { for: Entity filter: <expr>? filter_by: field, ... }
   * Soft keyword — only domain-level `query Name {` enters this path.
   */
  parseQuery() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    let filter;
    const filterBy = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        forEntity = this.parseForEntityRef();
      } else if (token.value === "filter") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        filter = this.parseExpression();
      } else if (token.value === "filter_by") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        filterBy.push(this.parseIdentifier());
        while (this.match("COMMA")) {
          if (this.check("RBRACE")) break;
          filterBy.push(this.parseIdentifier());
        }
      } else {
        throw unexpectedToken(token, "query member (for, filter, filter_by)");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (!forEntity) {
      this.errors.addError(
        `Query '${name.name}' requires for: <Entity>`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    if (!filter && filterBy.length === 0) {
      this.errors.addError(
        `Query '${name.name}' requires filter: or filter_by:`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "QueryDecl",
      name,
      forEntity: forEntity ?? {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [], location: name.location },
        location: name.location
      },
      ...filter === void 0 ? {} : { filter },
      filterBy,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * job Name { for: Entity schedule: recurring cadence: weekly action: Behavior? }
   */
  parseJob() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    let schedule;
    let cadence;
    let action;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        forEntity = this.parseForEntityRef();
      } else if (token.value === "schedule") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        schedule = this.parseIdentifier();
      } else if (token.value === "cadence") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        cadence = this.parseIdentifier();
      } else if (token.value === "action") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        action = this.parseIdentifier();
      } else {
        throw unexpectedToken(token, "job member (for, schedule, cadence, action)");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (!forEntity) {
      this.errors.addError(
        `Job '${name.name}' requires for: <Entity>`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    if (!schedule) {
      this.errors.addError(
        `Job '${name.name}' requires schedule: recurring | once`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "JobDecl",
      name,
      forEntity: forEntity ?? {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [], location: name.location },
        location: name.location
      },
      schedule: schedule ?? { kind: "Identifier", name: "recurring", location: name.location },
      ...cadence === void 0 ? {} : { cadence },
      ...action === void 0 ? {} : { action },
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * notification Name { for: Entity? to: role event: Event? }
   */
  parseNotification() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    let to;
    let event;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        forEntity = this.parseForEntityRef();
      } else if (token.value === "to") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        to = this.parseIdentifier();
      } else if (token.value === "event") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        event = this.parseIdentifier();
      } else {
        throw unexpectedToken(token, "notification member (for, to, event)");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (!to) {
      this.errors.addError(
        `Notification '${name.name}' requires to: <role>`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "NotificationDecl",
      name,
      ...forEntity === void 0 ? {} : { forEntity },
      to: to ?? { kind: "Identifier", name: "staff", location: name.location },
      ...event === void 0 ? {} : { event },
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a double-entry money ledger:
   *
   *   ledger Wallet {
   *     account cash, user_balance, fees
   *     movement deposit  { debit: user_balance, credit: cash }
   *     movement withdraw { debit: cash,         credit: user_balance }
   *   }
   *
   * `account a, b, c` declares the named accounts (one or more `account` lines,
   * comma-separated). Each `movement m { debit: x, credit: y }` shifts value FROM
   * `credit` TO `debit`. Both endpoints must be declared accounts (validated in
   * codegen so a re-parse stays lossless).
   */
  parseLedger() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const accounts = [];
    const movements = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.value === "account" || token.value === "accounts") {
        this.advance();
        accounts.push(this.parseIdentifier());
        while (this.match("COMMA")) {
          if (this.check("RBRACE")) break;
          accounts.push(this.parseIdentifier());
        }
      } else if (token.value === "movement") {
        movements.push(this.parseLedgerMovement());
      } else {
        throw unexpectedToken(token, "ledger member (account, movement)");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (accounts.length < 2) {
      this.errors.addError(
        `Ledger '${name.name}' requires at least two accounts`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    if (movements.length === 0) {
      this.errors.addError(
        `Ledger '${name.name}' requires at least one movement`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "LedgerDecl",
      name,
      accounts,
      movements,
      location: mergeLocations(start.location, end.location)
    };
  }
  /** Parse one movement: `movement m { debit: a, credit: b }`. */
  parseLedgerMovement() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let debit;
    let credit;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.currentToken().value;
      if (key === "debit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        debit = this.parseIdentifier();
      } else if (key === "credit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        credit = this.parseIdentifier();
      } else {
        throw unexpectedToken(this.currentToken(), "movement member (debit, credit)");
      }
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (!debit || !credit) {
      this.errors.addError(
        `Movement '${name.name}' requires both a debit and a credit account`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    const fallback = name;
    return {
      kind: "LedgerMovement",
      name,
      debit: debit ?? fallback,
      credit: credit ?? fallback,
      location: mergeLocations(start.location, end.location)
    };
  }
  /** Parse one measure: `count`, or `sum|avg|min|max(<field>)`. */
  parseAggregateMeasure() {
    const fnToken = this.currentToken();
    const fnName = fnToken.value.toLowerCase();
    const valid = ["count", "sum", "avg", "min", "max"];
    if (!valid.includes(fnName)) {
      throw unexpectedToken(fnToken, "aggregate measure (count, sum, avg, min, max)");
    }
    this.advance();
    const fn = fnName;
    let field;
    if (this.check("LPAREN")) {
      this.advance();
      const qn = this.parseQualifiedName();
      field = qn.parts[qn.parts.length - 1];
      this.expect("RPAREN", "Expected ')'");
    } else if (fn !== "count") {
      throw expectedToken("'(' (measure requires a field)", this.currentToken());
    }
    return {
      kind: "AggregateMeasure",
      fn,
      field,
      location: field ? mergeLocations(fnToken.location, field.location) : fnToken.location
    };
  }
  parseConsistencySpec() {
    const start = this.currentToken();
    let mode = "eventual";
    let maxDelay;
    const strongFields = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "EVENTUAL" || token.value === "eventual") {
        mode = "eventual";
        this.advance();
        if (this.check("WITHIN") || this.currentToken().value === "within") {
          this.advance();
          maxDelay = this.parseDurationLiteral();
        }
      } else if (token.kind === "STRONG" || token.value === "strong") {
        mode = "strong";
        this.advance();
      } else if (token.kind === "STRONGLY_CONSISTENT" || token.value === "strongly_consistent") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        this.expect("LBRACKET", "Expected '['");
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          strongFields.push(this.parseIdentifier());
          this.match("COMMA");
        }
        this.expect("RBRACKET", "Expected ']'");
      } else {
        break;
      }
    }
    return {
      kind: "ConsistencySpec",
      mode,
      maxDelay,
      strongFields: strongFields.length > 0 ? strongFields : void 0,
      location: start.location
    };
  }
  parseCacheSpec() {
    const start = this.currentToken();
    let ttl = {
      kind: "DurationLiteral",
      value: 0,
      unit: "seconds",
      location: start.location
    };
    const invalidateOn = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "TTL" || token.value === "ttl") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        ttl = this.parseDurationLiteral();
      } else if (token.kind === "INVALIDATE_ON" || token.value === "invalidate_on") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        this.expect("LBRACKET", "Expected '['");
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          invalidateOn.push(this.parseExpression());
          this.match("COMMA");
        }
        this.expect("RBRACKET", "Expected ']'");
      } else {
        break;
      }
    }
    return {
      kind: "CacheSpec",
      ttl,
      invalidateOn,
      location: start.location
    };
  }
  // ============================================================================
  // SCENARIOS & CHAOS
  // ============================================================================
  parseScenarioBlock() {
    const start = this.advance();
    const behaviorName = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const scenarios = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      scenarios.push(this.parseScenario());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ScenarioBlock",
      behaviorName,
      scenarios,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseScenario() {
    this.expect("SCENARIO", "Expected 'scenario'");
    const name = this.parseStringLiteral();
    this.expect("LBRACE", "Expected '{'");
    const given = [];
    const when = [];
    const then = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "GIVEN" || token.value === "given") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          given.push(this.parseStatement());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "WHEN") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          when.push(this.parseStatement());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "THEN") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          then.push(this.parseExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "scenario block");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "Scenario",
      name,
      given,
      when,
      then,
      location: mergeLocations(name.location, end.location)
    };
  }
  parseStandaloneScenario() {
    const start = this.currentToken();
    const scenario = this.parseScenario();
    return {
      kind: "ScenarioBlock",
      behaviorName: { kind: "Identifier", name: "global", location: start.location },
      scenarios: [scenario],
      location: scenario.location
    };
  }
  parseChaosBlock() {
    const start = this.advance();
    const behaviorName = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const scenarios = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      scenarios.push(this.parseChaosScenario());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ChaosBlock",
      behaviorName,
      scenarios,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseChaosScenario() {
    if (this.check("CHAOS")) {
      this.advance();
    } else if (this.check("SCENARIO")) {
      this.advance();
    } else {
      throw expectedToken("'chaos' or 'scenario'", this.currentToken());
    }
    const name = this.parseStringLiteral();
    this.expect("LBRACE", "Expected '{'");
    const inject = [];
    const when = [];
    const then = [];
    const expectBlock = [];
    let withClause;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "INJECT" || token.value === "inject") {
        this.advance();
        if (this.check("LBRACE")) {
          this.advance();
          while (!this.check("RBRACE") && !this.isAtEnd()) {
            inject.push(this.parseInjection());
          }
          this.expect("RBRACE", "Expected '}'");
        } else {
          inject.push(this.parseChaosInlineInjection());
        }
      } else if (token.kind === "EXPECT" || token.value === "expect") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          expectBlock.push(this.parseChaosExpectation());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "WHEN") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          when.push(this.parseStatement());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "THEN") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          then.push(this.parseExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "WITH" || token.value === "with") {
        withClause = this.parseChaosWithClause();
      } else {
        throw unexpectedToken(token, "chaos scenario block");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    const injections = inject.map((inj) => ({
      kind: "ChaosInjection",
      type: {
        kind: "Identifier",
        name: typeof inj.type === "string" ? inj.type : "database_failure",
        location: inj.location
      },
      arguments: inj.parameters.map((p) => ({
        kind: "ChaosArgument",
        name: p.name,
        value: p.value,
        location: p.location
      })),
      location: inj.location
    }));
    const thenExpectations = then.map((expr) => ({
      kind: "ChaosExpectation",
      condition: expr,
      expression: expr,
      location: expr.location
    }));
    const expectations = [...expectBlock, ...thenExpectations];
    return {
      kind: "ChaosScenario",
      name,
      inject,
      when,
      then,
      injections,
      expectations,
      withClause,
      withClauses: withClause ? [withClause] : [],
      location: mergeLocations(name.location, end.location)
    };
  }
  /**
   * Parse inline chaos injection: inject <type> on <target> [with { key: value, ... }]
   * Called after 'inject' has been consumed.
   */
  parseChaosInlineInjection() {
    const startLoc = this.previousToken().location;
    const typeId = this.parseIdentifier();
    if (this.check("ON") || this.currentToken().value === "on") {
      this.advance();
    } else {
      throw expectedToken("'on'", this.currentToken());
    }
    const target = this.parseExpression();
    const parameters = [];
    if (this.check("WITH") || this.currentToken().value === "with") {
      this.advance();
      this.expect("LBRACE", "Expected '{'");
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        const paramName = this.parseIdentifier();
        this.expect("COLON", "Expected ':'");
        const paramValue = this.parseExpression();
        parameters.push({
          kind: "InjectionParam",
          name: paramName,
          value: paramValue,
          location: mergeLocations(paramName.location, paramValue.location)
        });
        this.match("COMMA");
      }
      this.expect("RBRACE", "Expected '}'");
    }
    return {
      kind: "Injection",
      type: typeId.name,
      target,
      parameters,
      location: mergeLocations(startLoc, this.previousToken().location)
    };
  }
  /**
   * Parse a single expectation expression inside an expect { } block.
   */
  parseChaosExpectation() {
    const condition = this.parseExpression();
    let description;
    if (this.check("STRING_LITERAL")) {
      description = this.parseStringLiteral();
    }
    return {
      kind: "ChaosExpectation",
      condition,
      description,
      expression: condition,
      location: description ? mergeLocations(condition.location, description.location) : condition.location
    };
  }
  /**
   * Parse scenario-level with { key: value, ... } clause → ChaosWithClause.
   */
  parseChaosWithClause() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const args = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      args.push(this.parseChaosArgument());
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ChaosWithClause",
      args,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a single key: value argument inside a with { } clause → ChaosArgument.
   */
  parseChaosArgument() {
    const name = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    const value = this.parseExpression();
    return {
      kind: "ChaosArgument",
      name,
      value,
      location: mergeLocations(name.location, value.location)
    };
  }
  // ============================================================================
  // FULL-STACK CONSTRUCTS
  // ============================================================================
  // --- API / ENDPOINTS ---
  parseApiBlock() {
    const start = this.advance();
    let name;
    let basePath;
    if (this.check("IDENTIFIER")) {
      name = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const endpoints = [];
    const middleware = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.value === "base" || token.value === "basePath") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        basePath = this.parseStringLiteral();
      } else if (token.kind === "MIDDLEWARE" || token.value === "middleware") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        middleware.push(this.parseExpression());
      } else if (token.kind === "ENDPOINT" || token.value === "endpoint") {
        endpoints.push(this.parseEndpointDecl());
      } else if (token.kind === "GET" || token.kind === "POST_METHOD" || token.kind === "PUT" || token.kind === "PATCH" || token.kind === "DELETE_METHOD" || token.kind === "WEBSOCKET") {
        endpoints.push(this.parseEndpointDecl());
      } else {
        throw unexpectedToken(token, "api block member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ApiBlock",
      name,
      basePath,
      endpoints,
      middleware,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseEndpointDecl() {
    const start = this.currentToken();
    if (this.check("ENDPOINT") || this.currentToken().value === "endpoint") {
      this.advance();
    }
    const methodToken = this.currentToken();
    let method = "GET";
    switch (methodToken.kind) {
      case "GET":
        method = "GET";
        this.advance();
        break;
      case "POST_METHOD":
        method = "POST";
        this.advance();
        break;
      case "PUT":
        method = "PUT";
        this.advance();
        break;
      case "PATCH":
        method = "PATCH";
        this.advance();
        break;
      case "DELETE_METHOD":
        method = "DELETE";
        this.advance();
        break;
      case "WEBSOCKET":
        method = "WEBSOCKET";
        this.advance();
        break;
      default:
        if (methodToken.value === "GET" || methodToken.value === "get") {
          method = "GET";
          this.advance();
        } else if (methodToken.value === "POST" || methodToken.value === "post") {
          method = "POST";
          this.advance();
        } else if (methodToken.value === "PUT" || methodToken.value === "put") {
          method = "PUT";
          this.advance();
        } else if (methodToken.value === "PATCH" || methodToken.value === "patch") {
          method = "PATCH";
          this.advance();
        } else if (methodToken.value === "DELETE" || methodToken.value === "delete") {
          method = "DELETE";
          this.advance();
        } else {
          throw unexpectedToken(methodToken, "HTTP method");
        }
    }
    const path = this.parseStringLiteral();
    let behavior;
    if (this.match("ARROW")) {
      behavior = this.parseIdentifier();
    }
    let description;
    let auth;
    const middlewareList = [];
    const params = [];
    const headers = [];
    let body;
    let response;
    if (this.check("LBRACE")) {
      this.advance();
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        const token = this.currentToken();
        if (token.kind === "DESCRIPTION" || token.value === "description") {
          description = this.parseDescriptionField();
        } else if (token.kind === "AUTH" || token.value === "auth") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          auth = this.parseExpression();
        } else if (token.kind === "MIDDLEWARE" || token.value === "middleware") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          middlewareList.push(this.parseExpression());
        } else if (token.kind === "PARAMS" || token.value === "params") {
          this.advance();
          this.expect("LBRACE", "Expected '{'");
          while (!this.check("RBRACE") && !this.isAtEnd()) {
            params.push(this.parseField());
          }
          this.expect("RBRACE", "Expected '}'");
        } else if (token.kind === "HEADERS" || token.value === "headers") {
          this.advance();
          this.expect("LBRACE", "Expected '{'");
          while (!this.check("RBRACE") && !this.isAtEnd()) {
            headers.push(this.parseField());
          }
          this.expect("RBRACE", "Expected '}'");
        } else if (token.kind === "BODY" || token.value === "body") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          body = this.parseTypeDefinition();
        } else if (token.value === "response") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          response = this.parseTypeDefinition();
        } else {
          throw unexpectedToken(token, "endpoint member");
        }
      }
      this.expect("RBRACE", "Expected '}'");
    }
    return {
      kind: "EndpointDecl",
      method,
      path,
      behavior,
      description,
      auth,
      middleware: middlewareList,
      params,
      headers,
      body,
      response,
      location: mergeLocations(start.location, this.previousToken().location)
    };
  }
  // --- STORAGE / PERSISTENCE ---
  parseStorageDecl() {
    const start = this.advance();
    const entity = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let engine = {
      kind: "StringLiteral",
      value: "postgres",
      location: entity.location
    };
    let table;
    let collection;
    const indexes = [];
    const migrations = [];
    const seeds = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "ENGINE" || token.value === "engine") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        engine = this.parseStringLiteral();
      } else if (token.kind === "TABLE" || token.value === "table") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        table = this.parseStringLiteral();
      } else if (token.kind === "COLLECTION" || token.value === "collection") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        collection = this.parseStringLiteral();
      } else if (token.kind === "INDEXES" || token.value === "indexes") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          indexes.push(this.parseIndexDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "MIGRATIONS" || token.value === "migrations") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          migrations.push(this.parseMigrationDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "SEEDS" || token.value === "seeds") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          seeds.push(this.parseSeedDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "storage member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "StorageDecl",
      entity,
      engine,
      table,
      collection,
      indexes,
      migrations,
      seeds,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseIndexDecl() {
    const fields = [];
    let unique = false;
    if (this.currentToken().value === "unique") {
      unique = true;
      this.advance();
    }
    fields.push(this.parseIdentifier());
    while (this.match("COMMA")) {
      fields.push(this.parseIdentifier());
    }
    return {
      kind: "IndexDecl",
      fields,
      unique,
      location: fields[0].location
    };
  }
  parseMigrationDecl() {
    const version = this.parseStringLiteral();
    this.expect("LBRACE", "Expected '{'");
    let description;
    const up = [];
    const down = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION" || token.value === "description") {
        description = this.parseDescriptionField();
      } else if (token.value === "up") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          up.push(this.parseBulletedExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.value === "down") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          down.push(this.parseBulletedExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "migration member");
      }
    }
    this.expect("RBRACE", "Expected '}'");
    return {
      kind: "MigrationDecl",
      version,
      description,
      up,
      down,
      location: version.location
    };
  }
  parseSeedDecl() {
    const name = this.parseStringLiteral();
    this.expect("LBRACE", "Expected '{'");
    const data = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      data.push(this.parseBulletedExpression());
    }
    this.expect("RBRACE", "Expected '}'");
    return {
      kind: "SeedDecl",
      name,
      data,
      location: name.location
    };
  }
  // --- WORKFLOWS ---
  parseWorkflowDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let description;
    const steps = [];
    let onFailure;
    let timeout;
    let input;
    let stepOrder = 1;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION" || token.value === "description") {
        description = this.parseDescriptionField();
      } else if (token.kind === "INPUT" || token.value === "input") {
        input = this.parseInput();
      } else if (token.kind === "STEP" || token.value === "step") {
        this.advance();
        let order = stepOrder++;
        if (this.check("NUMBER_LITERAL")) {
          order = parseInt(this.advance().value, 10);
          this.match("COLON");
        }
        const action = this.parseExpression();
        const step = {
          kind: "WorkflowStep",
          order,
          action,
          location: action.location
        };
        if (this.check("LBRACE")) {
          this.advance();
          while (!this.check("RBRACE") && !this.isAtEnd()) {
            const mod = this.currentToken();
            if (mod.kind === "TIMEOUT" || mod.value === "timeout") {
              this.advance();
              this.expect("COLON", "Expected ':'");
              step.timeout = this.parseDurationLiteral();
            } else if (mod.kind === "RETRY" || mod.value === "retry") {
              this.advance();
              this.expect("COLON", "Expected ':'");
              if (this.check("LBRACE")) {
                const blkStart = this.advance();
                let maxAttempts = 3;
                while (!this.check("RBRACE") && !this.isAtEnd()) {
                  const key = this.currentToken().value;
                  this.advance();
                  this.match("COLON");
                  const valTok = this.currentToken();
                  const val = this.parseExpression();
                  if (key === "maxRetries" || key === "maxAttempts") {
                    const n = parseInt(valTok.value, 10);
                    if (!isNaN(n)) maxAttempts = n;
                  }
                  this.match("COMMA");
                }
                this.expect("RBRACE", "Expected '}'");
                step.retry = { kind: "RetrySpec", maxAttempts, location: blkStart.location };
              } else {
                const maxAttempts = parseInt(this.advance().value, 10);
                step.retry = {
                  kind: "RetrySpec",
                  maxAttempts: isNaN(maxAttempts) ? 3 : maxAttempts,
                  location: this.previousToken().location
                };
              }
            } else if (mod.kind === "ROLLBACK" || mod.value === "rollback") {
              this.advance();
              this.expect("COLON", "Expected ':'");
              step.rollback = this.parseExpression();
            } else if (mod.kind === "PARALLEL" || mod.value === "parallel") {
              this.advance();
              step.parallel = true;
            } else if (mod.value === "foreach") {
              this.advance();
              this.expect("COLON", "Expected ':'");
              step.foreach = this.parseExpression();
            } else if (mod.kind === "AWAIT_KW" || mod.value === "await") {
              this.advance();
              step.awaitCondition = this.parseExpression();
              if (this.check("WITHIN") || this.currentToken().value === "within") {
                this.advance();
                step.awaitTimeout = this.parseDurationLiteral();
              }
            } else if ((mod.type === "IDENTIFIER" || mod.type === "KEYWORD") && (mod.value === "dependsOn" || mod.value === "needs" || mod.value === "after") && this.peekNextToken()?.kind === "COLON") {
              this.advance();
              this.advance();
              const deps = [];
              const pushNum = (raw) => {
                const n = parseInt(raw, 10);
                if (!isNaN(n) && !deps.includes(n)) deps.push(n);
              };
              if (this.check("LBRACKET")) {
                this.advance();
                while (!this.check("RBRACKET") && !this.isAtEnd()) {
                  if (this.check("NUMBER_LITERAL")) pushNum(this.advance().value);
                  else this.advance();
                }
                this.expect("RBRACKET", "Expected ']'");
              } else if (this.check("NUMBER_LITERAL")) {
                pushNum(this.advance().value);
              }
              if (deps.length > 0) step.dependsOn = deps;
            } else if ((mod.type === "IDENTIFIER" || mod.type === "KEYWORD") && this.peekNextToken()?.kind === "COLON") {
              const key = mod.value;
              this.advance();
              this.advance();
              const value = this.parseExpression();
              if (key === "condition") step.awaitCondition = value;
            } else {
              throw unexpectedToken(mod, "workflow step modifier");
            }
          }
          this.expect("RBRACE", "Expected '}'");
        }
        steps.push(step);
      } else if (token.kind === "ON_FAILURE" || token.value === "on_failure") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        onFailure = this.parseExpression();
      } else if (token.kind === "TIMEOUT" || token.value === "timeout") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        timeout = this.parseDurationLiteral();
      } else {
        throw unexpectedToken(token, "workflow member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "WorkflowDecl",
      name,
      description,
      steps,
      onFailure,
      timeout,
      input,
      location: mergeLocations(start.location, end.location)
    };
  }
  // --- EVENTS ---
  parseEventDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let description;
    const payload = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION" || token.value === "description") {
        description = this.parseDescriptionField();
      } else {
        payload.push(this.parseField());
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "EventDecl",
      name,
      description,
      payload,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseHandlerDecl() {
    const start = this.advance();
    let isAsync = false;
    if (this.check("ASYNC_KW") || this.currentToken().value === "async") {
      isAsync = true;
      this.advance();
    }
    const event = this.parseIdentifier();
    let name;
    if (this.match("ARROW")) {
      name = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const action = this.parseExpression();
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "HandlerDecl",
      event,
      name,
      action,
      async: isAsync,
      location: mergeLocations(start.location, end.location)
    };
  }
  // --- SCREENS / UI ---
  parseScreenDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let description;
    let route;
    let layout;
    const components = [];
    const navigation = [];
    let audience;
    let authentication;
    let visibility;
    let contextEntity;
    let allowedActions;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION" || token.value === "description") {
        description = this.parseDescriptionField();
      } else if (token.value === "route") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        route = this.parseStringLiteral();
      } else if (token.kind === "LAYOUT" || token.value === "layout") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        layout = this.parseIdentifier();
      } else if (token.value === "audience") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        audience = this.parseIdentifier();
      } else if (token.value === "authentication") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        authentication = this.parseIdentifier();
      } else if (token.value === "visibility") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        visibility = this.parseIdentifier();
      } else if (token.value === "entity" || token.value === "context") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        contextEntity = this.parseIdentifier();
      } else if (token.value === "allowed_actions" || token.value === "allowedActions") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        allowedActions = this.parseIdentifierSet();
      } else if (token.kind === "COMPONENT" || token.value === "component") {
        components.push(this.parseComponentDecl());
      } else if (token.kind === "FORM" || token.value === "form") {
        components.push(this.parseFormComponent());
      } else if (token.kind === "NAVIGATION" || token.value === "navigation") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          navigation.push(this.parseNavigationDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "screen member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ScreenDecl",
      name,
      description,
      route,
      layout,
      components,
      navigation,
      ...audience === void 0 ? {} : { audience },
      ...authentication === void 0 ? {} : { authentication },
      ...visibility === void 0 ? {} : { visibility },
      ...contextEntity === void 0 ? {} : { contextEntity },
      ...allowedActions === void 0 || allowedActions.length === 0 ? {} : { allowedActions },
      location: mergeLocations(start.location, end.location)
    };
  }
  parseComponentDecl() {
    this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let type = "custom";
    let behavior;
    let entity;
    const fields = [];
    let submit;
    const actions = [];
    let style;
    let refreshOn;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.value === "refresh_on") {
        if (refreshOn) throw unexpectedToken(token, "a single 'refresh_on' list");
        this.advance();
        this.expect("COLON", "Expected ':'");
        this.expect("LBRACKET", "Expected '['");
        refreshOn = [];
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          refreshOn.push(this.parseIdentifier());
          if (!this.match("COMMA")) break;
        }
        this.expect("RBRACKET", "Expected ']'");
      } else if (token.kind === "TYPE" || token.value === "type") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        type = this.advance().value;
      } else if (token.kind === "BEHAVIOR" || token.value === "behavior") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        behavior = this.parseIdentifier();
      } else if (token.kind === "ENTITY" || token.value === "entity") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        entity = this.parseIdentifier();
      } else if (token.kind === "FIELDS" || token.value === "fields") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          fields.push(this.parseScreenFieldDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "SUBMIT" || token.value === "submit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        submit = this.parseStringLiteral();
      } else if (token.value === "style") {
        style = this.parseStyleBlock(style);
      } else {
        throw unexpectedToken(token, "component member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ComponentDecl",
      name,
      type,
      behavior,
      entity,
      fields,
      submit,
      actions,
      ...style === void 0 ? {} : { style },
      ...refreshOn === void 0 ? {} : { refreshOn },
      location: mergeLocations(name.location, end.location)
    };
  }
  parseDesignDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    const block = this.parseStyleBlockBody();
    return {
      kind: "DesignDecl",
      name,
      properties: block.props,
      location: mergeLocations(start.location, block.end.location)
    };
  }
  /**
   * `style { key: "value" … }` — native design properties on a component.
   * A repeated key is a parse error (the property set must be unambiguous).
   */
  parseStyleBlock(existing) {
    this.advance();
    return this.parseStyleBlockBody(existing).props;
  }
  parseStyleBlockBody(existing) {
    this.expect("LBRACE", "Expected '{'");
    const props = existing ? [...existing] : [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const keyToken = this.currentToken();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyToken.value)) {
        throw unexpectedToken(keyToken, "style property name");
      }
      this.advance();
      const key = { kind: "Identifier", name: keyToken.value, location: keyToken.location };
      if (props.some((p) => p.name.name === key.name)) {
        throw unexpectedToken(keyToken, `unique style property (duplicate '${key.name}')`);
      }
      this.expect("COLON", "Expected ':'");
      const value = this.parseStringLiteral();
      this.match("COMMA");
      props.push({
        kind: "StyleProperty",
        name: key,
        value,
        location: mergeLocations(keyToken.location, value.location)
      });
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return { props, end };
  }
  parseFormComponent() {
    const start = this.advance();
    const name = this.parseIdentifier();
    let behavior;
    if (this.match("ARROW")) {
      behavior = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const fields = [];
    let submit;
    let style;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "SUBMIT" || token.value === "submit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        submit = this.parseStringLiteral();
      } else if (token.value === "style" && this.peekNextToken()?.kind === "LBRACE") {
        style = this.parseStyleBlock(style);
      } else {
        fields.push(this.parseScreenFieldDecl());
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ComponentDecl",
      name,
      type: "form",
      behavior,
      fields,
      submit,
      actions: [],
      ...style === void 0 ? {} : { style },
      location: mergeLocations(start.location, end.location)
    };
  }
  parseScreenFieldDecl() {
    const name = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    let inputType;
    let label;
    let validation;
    let required;
    if (this.check("STRING_LITERAL")) {
      inputType = this.parseStringLiteral();
    } else if (this.check("IDENTIFIER") || this.check("STRING_TYPE") || this.check("INT_TYPE") || this.check("DECIMAL_TYPE") || this.check("BOOLEAN_TYPE") || this.check("TIMESTAMP_TYPE") || this.check("UUID_TYPE") || this.check("DURATION_TYPE")) {
      inputType = {
        kind: "StringLiteral",
        value: this.advance().value,
        location: this.previousToken().location
      };
    }
    if (this.check("LBRACKET")) {
      this.advance();
      while (!this.check("RBRACKET") && !this.isAtEnd()) {
        const annot = this.currentToken();
        if (annot.value === "required") {
          required = true;
          this.advance();
        } else if (annot.value === "label") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          label = this.parseStringLiteral();
        } else if (annot.value === "validate" || annot.kind === "VALIDATE") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          validation = this.parseExpression();
        } else {
          this.advance();
        }
        this.match("COMMA");
      }
      this.expect("RBRACKET", "Expected ']'");
    }
    return {
      kind: "ScreenFieldDecl",
      name,
      inputType,
      label,
      validation,
      required,
      location: name.location
    };
  }
  parseNavigationDecl() {
    const label = this.parseStringLiteral();
    this.expect("ARROW", "Expected '->'");
    let target;
    if (this.check("STRING_LITERAL")) {
      target = this.parseStringLiteral();
    } else {
      target = this.parseIdentifier();
    }
    return {
      kind: "NavigationDecl",
      label,
      target,
      location: label.location
    };
  }
  // --- CONFIG / ENVIRONMENT ---
  parseConfigBlock() {
    const start = this.advance();
    let name;
    if (this.check("IDENTIFIER")) {
      name = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const entries = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      entries.push(this.parseConfigEntry());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ConfigBlock",
      name,
      entries,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseConfigEntry() {
    const key = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    let source = "default";
    let reference;
    let defaultValue;
    let required = true;
    const token = this.currentToken();
    if (token.kind === "ENV" || token.value === "env") {
      source = "env";
      this.advance();
      this.expect("LPAREN", "Expected '('");
      reference = this.parseStringLiteral();
      this.expect("RPAREN", "Expected ')'");
    } else if (token.kind === "SECRET" || token.value === "secret") {
      source = "secret";
      this.advance();
      this.expect("LPAREN", "Expected '('");
      reference = this.parseStringLiteral();
      this.expect("RPAREN", "Expected ')'");
    } else if (token.kind === "STRING_LITERAL") {
      source = "default";
      reference = this.parseStringLiteral();
      required = false;
    } else {
      source = "default";
      const value = this.parseExpression();
      reference = { kind: "StringLiteral", value: "", location: value.location };
      defaultValue = value;
      required = false;
    }
    if (this.match("ASSIGN")) {
      defaultValue = this.parseExpression();
      required = false;
    }
    if (this.check("LBRACKET")) {
      this.advance();
      if (this.currentToken().value === "required") {
        required = true;
        this.advance();
      } else if (this.currentToken().value === "optional") {
        required = false;
        this.advance();
      }
      this.expect("RBRACKET", "Expected ']'");
    }
    return {
      kind: "ConfigEntry",
      key,
      source,
      reference,
      defaultValue,
      required,
      location: key.location
    };
  }
  parseInjection() {
    const start = this.currentToken();
    const typeExpr = this.parseExpression();
    let injectionType = "database_failure";
    const parameters = [];
    if (typeExpr.kind === "CallExpr") {
      const callee = typeExpr.callee;
      if (callee.kind === "Identifier") {
        injectionType = callee.name;
      }
      for (const arg of typeExpr.arguments) {
        if (arg.kind === "BinaryExpr" && arg.operator === "==") {
        }
      }
    }
    return {
      kind: "Injection",
      type: injectionType,
      target: typeExpr,
      parameters,
      location: mergeLocations(start.location, typeExpr.location)
    };
  }
  parseStatement() {
    const start = this.currentToken();
    const tokenType = this.currentToken().type;
    if ((tokenType === "IDENTIFIER" || tokenType === "KEYWORD") && this.peekNextToken()?.kind === "ASSIGN") {
      const target = this.parseIdentifier();
      this.expect("ASSIGN", "Expected '='");
      const value = this.parseExpression();
      return {
        kind: "AssignmentStmt",
        target,
        value,
        location: mergeLocations(start.location, value.location)
      };
    }
    const expr = this.parseExpression();
    if (expr.kind === "CallExpr") {
      return {
        kind: "CallStmt",
        call: expr,
        location: expr.location
      };
    }
    return {
      kind: "CallStmt",
      call: {
        kind: "CallExpr",
        callee: expr,
        arguments: [],
        location: expr.location
      },
      location: expr.location
    };
  }
  // ============================================================================
  // EXPRESSIONS
  // ============================================================================
};

// packages/isl/parser/src/parser.ts
function parse(source, filename) {
  const parser = new StatementParser(filename);
  return parser.parse(source);
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  parse
});
