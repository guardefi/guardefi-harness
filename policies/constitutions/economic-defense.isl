// Defensive MEV and economic stress constitution for GuardeFi protocol release assurance.
domain EconomicDefense {
  version: "1.0.0"
  entity DefenseBounds {
    maxOrderingDriftBps: Int
    maxSandwichLossBps: Int
    maxOracleShockBadDebtBps: Int
    oracleMaxStalenessSeconds: Int
    minVirtualShareOffset: Int
    maxShareDonationLossBps: Int
    minHealthFactorBps: Int
    minLiquidationCliffBps: Int
    maxJitDilutionBps: Int
    requireSlippageGuard: Boolean
    requireOracleFreshness: Boolean
    requireBackingConservation: Boolean
    requireTwinRefuted: Boolean
    requireReadOnlyProxy: Boolean
    invariants {
      - maxOrderingDriftBps <= 50
      - maxSandwichLossBps <= 100
      - maxOracleShockBadDebtBps == 0
      - oracleMaxStalenessSeconds <= 3600
      - minVirtualShareOffset >= 1000
      - maxShareDonationLossBps <= 10
      - minHealthFactorBps >= 10500
      - minLiquidationCliffBps >= 500
      - maxJitDilutionBps <= 250
      - requireSlippageGuard == true
      - requireOracleFreshness == true
      - requireBackingConservation == true
      - requireTwinRefuted == true
      - requireReadOnlyProxy == true
    }
  }
}
