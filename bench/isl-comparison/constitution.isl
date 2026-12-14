domain Configuration {
  version: "1.0.0"
  entity State {
    decimals: Int
    invariants {
      - decimals == 6
    }
  }
}
