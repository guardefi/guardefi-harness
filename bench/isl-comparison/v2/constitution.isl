domain Configuration {
  version: "2.0.0"
  entity State {
    decimals: Int
    feeBps: Int
    paused: Boolean
    maxSupply: Int
    invariants {
      - decimals == 6
      - feeBps <= 500
      - paused == false
      - maxSupply <= 1000000
    }
  }
}
