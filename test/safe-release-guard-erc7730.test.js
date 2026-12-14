'use strict';
// The ERC-7730 descriptor must describe exactly the EIP-712 types SafeReleaseGuard hashes,
// or wallets would show attesters fields that differ from what they sign.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'upgrade-gate/src/SafeReleaseGuard.sol'), 'utf8');
const descriptor = JSON.parse(fs.readFileSync(path.join(root, 'upgrade-gate/erc7730/safe-release-guard.eip712.json'), 'utf8'));

/** Joined string literals inside `NAME = keccak256( ... );` in the contract source. */
function hashedString(name) {
  const m = source.match(new RegExp(name + '\\s*=\\s*keccak256\\(([\\s\\S]*?)\\);'));
  assert.ok(m, 'missing ' + name);
  return [...m[1].matchAll(/"([^"]*)"/g)].map(x => x[1]).join('');
}

const encodeType = (primary, types) => primary + '(' + types[primary].map(f => f.type + ' ' + f.name).join(',') + ')';

test('ERC-7730 schemas match the contract type strings and domain', () => {
  const { domain, schemas } = descriptor.context.eip712;
  assert.equal(domain.name, hashedString('DOMAIN_NAME_HASH'));
  assert.equal(domain.version, hashedString('DOMAIN_VERSION_HASH'));
  const expected = {
    ReleaseApproval: hashedString('RELEASE_APPROVAL_TYPEHASH'),
    GovernanceApproval: hashedString('GOVERNANCE_APPROVAL_TYPEHASH'),
  };
  assert.deepEqual(schemas.map(s => s.primaryType).sort(), Object.keys(expected).sort());
  for (const s of schemas) {
    assert.equal(encodeType('EIP712Domain', s.types), hashedString('DOMAIN_TYPEHASH'));
    assert.equal(encodeType(s.primaryType, s.types), expected[s.primaryType]);
  }
});

test('ERC-7730 display shows and requires every signed field', () => {
  for (const s of descriptor.context.eip712.schemas) {
    const format = descriptor.display.formats[encodeType(s.primaryType, s.types)];
    assert.ok(format, 'no display format for ' + s.primaryType);
    const names = s.types[s.primaryType].map(f => f.name).sort();
    assert.deepEqual(format.fields.map(f => f.path).sort(), names, s.primaryType + ' fields');
    assert.deepEqual([...format.required].sort(), names, s.primaryType + ' required');
  }
});
