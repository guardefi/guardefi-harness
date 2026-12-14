// Hardhat-layout held-out project (contracts/, no foundry.toml). Settings mirror the Foundry suites:
// solc 0.8.28, optimizer off, no metadata hash, so deployed bytecode is reproducible.
module.exports = {
  solidity: {
    version: '0.8.28',
    settings: {
      optimizer: { enabled: false, runs: 200 },
      metadata: { bytecodeHash: 'none', appendCBOR: false },
      outputSelection: { '*': { '*': ['storageLayout'] } },
    },
  },
  paths: { sources: './contracts', artifacts: './artifacts', cache: './cache' },
};
