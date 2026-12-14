// Lexical analyzer & `implementation { ... }` extractor for Executable ISLX (.islx)

const KEYWORDS = new Set([
  'state',
  'export',
  'fn',
  'effects',
  'let',
  'mut',
  'const',
  'if',
  'else',
  'while',
  'return',
  'perform',
  'true',
  'false',
  'null',
]);

const MULTI_CHAR_OPS = [
  '===',
  '!==',
  '>>>',
  '==',
  '!=',
  '<=',
  '>=',
  '&&',
  '||',
  '??',
  '<<',
  '>>',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '&=',
  '|=',
  '^=',
];

const SINGLE_CHAR_TOKENS = new Set([
  '{',
  '}',
  '(',
  ')',
  '[',
  ']',
  ';',
  ',',
  ':',
  '.',
  '?',
  '+',
  '-',
  '*',
  '/',
  '%',
  '=',
  '<',
  '>',
  '!',
  '~',
  '&',
  '|',
  '^',
]);

function isIdentStart(ch) {
  const code = ch.charCodeAt(0);
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 || // _
    code === 36 // $
  );
}

function isIdentPart(ch) {
  const code = ch.charCodeAt(0);
  return (
    isIdentStart(ch) ||
    (code >= 48 && code <= 57) // 0-9
  );
}

function isDigit(ch) {
  const code = ch.charCodeAt(0);
  return code >= 48 && code <= 57;
}

function isHexDigit(ch) {
  const code = ch.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102)
  );
}

function isWhitespace(ch) {
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n';
}

/**
 * Extracts a top-level (or domain-embedded) `implementation { ... }` block
 * from an `.islx` source string, cleanly separating the normative ISL contract
 * (`pureIslSource`) from the executable `implementationSource`.
 */
export function extractImplementationBlock(islxSource) {
  const src = String(islxSource ?? '');
  const len = src.length;
  let i = 0;

  while (i < len) {
    const ch = src[i];

    // Skip line comments
    if (ch === '/' && src[i + 1] === '/') {
      i += 2;
      while (i < len && src[i] !== '\n') i += 1;
      continue;
    }

    // Skip block comments
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < len && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }

    // Skip string literals
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      while (i < len && src[i] !== quote) {
        if (src[i] === '\\') i += 2;
        else i += 1;
      }
      i += 1;
      continue;
    }

    // Detect `implementation` keyword followed by `{`
    if (
      src.startsWith('implementation', i) &&
      (i === 0 || !isIdentPart(src[i - 1])) &&
      (i + 14 >= len || !isIdentPart(src[i + 14]))
    ) {
      // Make sure it's not a property access like `.implementation`
      let prev = i - 1;
      while (prev >= 0 && isWhitespace(src[prev])) prev -= 1;
      if (prev >= 0 && src[prev] === '.') {
        i += 14;
        continue;
      }

      // Skip whitespace and comments between `implementation` and `{`
      let j = i + 14;
      while (j < len) {
        if (isWhitespace(src[j])) {
          j += 1;
        } else if (src[j] === '/' && src[j + 1] === '/') {
          j += 2;
          while (j < len && src[j] !== '\n') j += 1;
        } else if (src[j] === '/' && src[j + 1] === '*') {
          j += 2;
          while (j < len && !(src[j] === '*' && src[j + 1] === '/')) j += 1;
          j += 2;
        } else {
          break;
        }
      }

      if (j < len && src[j] === '{') {
        const blockStart = i;
        const bodyStart = j + 1;
        let depth = 1;
        let k = bodyStart;
        while (k < len && depth > 0) {
          const c = src[k];
          if (c === '/' && src[k + 1] === '/') {
            k += 2;
            while (k < len && src[k] !== '\n') k += 1;
            continue;
          }
          if (c === '/' && src[k + 1] === '*') {
            k += 2;
            while (k < len && !(src[k] === '*' && src[k + 1] === '/')) k += 1;
            k += 2;
            continue;
          }
          if (c === '"' || c === "'") {
            const q = c;
            k += 1;
            while (k < len && src[k] !== q) {
              if (src[k] === '\\') k += 2;
              else k += 1;
            }
            k += 1;
            continue;
          }
          if (c === '{') depth += 1;
          else if (c === '}') depth -= 1;
          k += 1;
        }

        if (depth !== 0) {
          throw new SyntaxError('Unterminated implementation { ... } block');
        }

        const bodyEnd = k - 1;
        const blockEnd = k;
        const implementationSource = src.slice(bodyStart, bodyEnd);
        const before = src.slice(0, blockStart).replace(/[ \t]+$/, '');
        const after = src.slice(blockEnd).replace(/^[ \t]*\r?\n/, '');
        const pureIslSource = (before + after).trimEnd() + (src.endsWith('\n') ? '\n' : '');

        return {
          pureIslSource: pureIslSource.trim().length > 0 ? pureIslSource : '',
          implementationSource,
          hasImplementation: true,
        };
      }
    }

    i += 1;
  }

  return {
    pureIslSource: src,
    implementationSource: '',
    hasImplementation: false,
  };
}

/**
 * Extracts the `domain <Name>` identifier from an `.islx` source if present.
 */
export function detectDomainName(islxSource) {
  const m = String(islxSource ?? '').match(/\bdomain\s+([A-Za-z_][A-Za-z0-9_]*)\b/);
  return m ? m[1] : null;
}

/**
 * Tokenizes ISLX implementation source code into a flat token array ending with EOF.
 */
export function tokenize(source) {
  const src = String(source ?? '');
  const len = src.length;
  const tokens = [];
  let i = 0;
  let line = 1;
  let col = 1;

  const advance = (n = 1) => {
    for (let k = 0; k < n; k += 1) {
      if (src[i] === '\n') {
        line += 1;
        col = 1;
      } else {
        col += 1;
      }
      i += 1;
    }
  };

  while (i < len) {
    const ch = src[i];

    // Whitespace
    if (isWhitespace(ch)) {
      advance(1);
      continue;
    }

    // Line comment
    if (ch === '/' && src[i + 1] === '/') {
      advance(2);
      while (i < len && src[i] !== '\n') advance(1);
      continue;
    }

    // Block comment
    if (ch === '/' && src[i + 1] === '*') {
      const startLine = line;
      const startCol = col;
      advance(2);
      while (i < len && !(src[i] === '*' && src[i + 1] === '/')) {
        advance(1);
      }
      if (i >= len) {
        const err = new SyntaxError(`Unterminated block comment at ${startLine}:${startCol}`);
        err.code = 'LEX_ERROR';
        err.line = startLine;
        err.col = startCol;
        throw err;
      }
      advance(2);
      continue;
    }

    const startLine = line;
    const startCol = col;

    // String literal ("..." or '...')
    if (ch === '"' || ch === "'") {
      const quote = ch;
      advance(1);
      let strVal = '';
      while (i < len && src[i] !== quote) {
        if (src[i] === '\n') {
          const err = new SyntaxError(`Unterminated string literal at ${startLine}:${startCol}`);
          err.code = 'LEX_ERROR';
          err.line = startLine;
          err.col = startCol;
          throw err;
        }
        if (src[i] === '\\') {
          advance(1);
          if (i >= len) {
            const err = new SyntaxError(`Unterminated escape in string at ${startLine}:${startCol}`);
            err.code = 'LEX_ERROR';
            err.line = startLine;
            err.col = startCol;
            throw err;
          }
          const esc = src[i];
          advance(1);
          switch (esc) {
            case 'n': strVal += '\n'; break;
            case 'r': strVal += '\r'; break;
            case 't': strVal += '\t'; break;
            case '\\': strVal += '\\'; break;
            case '"': strVal += '"'; break;
            case "'": strVal += "'"; break;
            case '0': strVal += '\0'; break;
            case 'x': {
              const hex = src.slice(i, i + 2);
              if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
                const err = new SyntaxError(`Invalid \\x escape at ${line}:${col}`);
                err.code = 'LEX_ERROR';
                err.line = line;
                err.col = col;
                throw err;
              }
              advance(2);
              strVal += String.fromCharCode(parseInt(hex, 16));
              break;
            }
            case 'u': {
              const hex = src.slice(i, i + 4);
              if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
                const err = new SyntaxError(`Invalid \\u escape at ${line}:${col}`);
                err.code = 'LEX_ERROR';
                err.line = line;
                err.col = col;
                throw err;
              }
              advance(4);
              strVal += String.fromCharCode(parseInt(hex, 16));
              break;
            }
            default:
              strVal += esc;
              break;
          }
        } else {
          strVal += src[i];
          advance(1);
        }
      }
      if (i >= len) {
        const err = new SyntaxError(`Unterminated string literal at ${startLine}:${startCol}`);
        err.code = 'LEX_ERROR';
        err.line = startLine;
        err.col = startCol;
        throw err;
      }
      advance(1); // closing quote
      tokens.push({ type: 'STRING', value: strVal, line: startLine, col: startCol });
      continue;
    }

    // Numeric literal (decimal or 0x hex, optional trailing `n` for BigInt, optional `_` separators)
    if (isDigit(ch)) {
      let raw = '';
      let isHex = false;
      if (ch === '0' && (src[i + 1] === 'x' || src[i + 1] === 'X')) {
        isHex = true;
        raw += src.slice(i, i + 2);
        advance(2);
        while (i < len && (isHexDigit(src[i]) || src[i] === '_')) {
          if (src[i] !== '_') raw += src[i];
          advance(1);
        }
        if (raw.length <= 2) {
          const err = new SyntaxError(`Invalid hex literal at ${startLine}:${startCol}`);
          err.code = 'LEX_ERROR';
          err.line = startLine;
          err.col = startCol;
          throw err;
        }
      } else {
        while (i < len && (isDigit(src[i]) || src[i] === '_')) {
          if (src[i] !== '_') raw += src[i];
          advance(1);
        }
      }

      if (i < len && src[i] === 'n') {
        advance(1);
        const bigVal = BigInt(raw);
        tokens.push({
          type: 'BIGINT',
          value: bigVal.toString(10),
          line: startLine,
          col: startCol,
        });
      } else {
        const bigVal = BigInt(raw);
        if (
          bigVal >= BigInt(Number.MIN_SAFE_INTEGER) &&
          bigVal <= BigInt(Number.MAX_SAFE_INTEGER)
        ) {
          tokens.push({
            type: 'INT',
            value: Number(bigVal),
            line: startLine,
            col: startCol,
          });
        } else {
          tokens.push({
            type: 'BIGINT',
            value: bigVal.toString(10),
            line: startLine,
            col: startCol,
          });
        }
      }
      continue;
    }

    // Identifier / Keyword
    if (isIdentStart(ch)) {
      let ident = '';
      while (i < len && isIdentPart(src[i])) {
        ident += src[i];
        advance(1);
      }
      if (KEYWORDS.has(ident)) {
        tokens.push({ type: 'KEYWORD', value: ident, line: startLine, col: startCol });
      } else {
        tokens.push({ type: 'IDENT', value: ident, line: startLine, col: startCol });
      }
      continue;
    }

    // Multi-character operators (longest match first)
    let matchedMulti = null;
    for (const op of MULTI_CHAR_OPS) {
      if (src.startsWith(op, i)) {
        matchedMulti = op;
        break;
      }
    }
    if (matchedMulti) {
      advance(matchedMulti.length);
      tokens.push({ type: 'PUNCT', value: matchedMulti, line: startLine, col: startCol });
      continue;
    }

    // Single-character punctuation / operators
    if (SINGLE_CHAR_TOKENS.has(ch)) {
      advance(1);
      tokens.push({ type: 'PUNCT', value: ch, line: startLine, col: startCol });
      continue;
    }

    const err = new SyntaxError(`Unexpected character '${ch}' at ${startLine}:${startCol}`);
    err.code = 'LEX_ERROR';
    err.line = startLine;
    err.col = startCol;
    throw err;
  }

  tokens.push({ type: 'EOF', value: '', line, col });
  return tokens;
}
