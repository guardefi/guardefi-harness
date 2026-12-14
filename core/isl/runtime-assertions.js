const { createHash } = require('node:crypto');
const { embeddedProperties } = require('./embedded-properties');

function compileRuntimeAssertions(compiled) {
  const properties = embeddedProperties(compiled);
  const grouped = new Map();
  for (const property of properties) {
    if (!grouped.has(property.signature)) grouped.set(property.signature, []);
    const group = grouped.get(property.signature);
    if (group.some((other) => other.bool !== property.bool || other.bits !== property.bits)) {
      throw new Error('Inconsistent ABI types for one runtime getter.');
    }
    group.push(property);
  }
  const blocks = [];
  for (const [signature, group] of grouped) {
    const { bool, bits } = group[0];
    const body = [
      '        {',
      `            bytes4 selector = bytes4(keccak256("${signature}"));`,
      '            uint256 word = _read(target, selector);',
    ];
    if (bool || bits !== 256) {
      const limit = bool ? '1' : `type(uint${bits}).max`;
      body.push(`            if (word > ${limit}) revert NoncanonicalWord(target, selector);`);
    }
    for (const { id, op, literal } of group) {
      body.push(`            if (!(word ${op} ${literal})) revert PropertyViolation(target, selector, keccak256("${id}"));`);
    }
    blocks.push([...body, '        }'].join('\n'));
  }

  const source = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Bind target to your reviewed deployment and invoke check() at the operation's decision point.
library GuardefiRuntimeAssertions {
    bytes32 internal constant SOURCE_SHA256 = 0x${compiled.sourceSha256};
    error NoRuntimeCode(address target);
    error GetterUnavailable(address target, bytes4 getter);
    error NoncanonicalWord(address target, bytes4 getter);
    error PropertyViolation(address target, bytes4 getter, bytes32 propertyId);

    function check(address target) internal view {
        if (target.code.length == 0) revert NoRuntimeCode(target);
${blocks.join('\n')}
    }

    function _read(address target, bytes4 selector) private view returns (uint256 word) {
        bool ok;
        uint256 size;
        // Request exactly four selector bytes and copy at most one ABI word.
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, selector)
            ok := staticcall(1000000, target, ptr, 4, ptr, 32)
            size := returndatasize()
            word := mload(ptr)
        }
        if (!ok || size != 32) revert GetterUnavailable(target, selector);
    }
}
`;
  return { target: 'runtime-assertions', file: 'GuardefiRuntimeAssertions.sol', source,
    sha256: createHash('sha256').update(source, 'utf8').digest('hex') };
}
module.exports = { compileRuntimeAssertions };
