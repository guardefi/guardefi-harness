domain Treasury {
  version: "1.0.0"

  entity State {
    totalSupply: Int

    invariants {
      - totalSupply <= 1000000
    }
  }
}
