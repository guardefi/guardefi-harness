// @islx/codegen-evm — Deterministic Solidity ^0.8.24 Compiler & GuardeFi Smart-Contract Upgrade Assurance Gate
// Frontier 4A

import {
  computeErc7201Slot,
  computeStorageLayout,
  emitSolidityContract,
  keccak256Hex,
  mapIslxTypeToSolidity,
} from './solidity-emitter.mjs';
import {
  compareStorageLayouts,
  verifyGuardeFiUpgrade,
} from './upgrade-guard.mjs';

export {
  keccak256Hex,
  computeErc7201Slot,
  mapIslxTypeToSolidity,
  computeStorageLayout,
  emitSolidityContract,
  compareStorageLayouts,
  verifyGuardeFiUpgrade,
};
