domain StaticWord {
  version: "1.0.0"

  entity CallEffects {
    persistentWrites: Boolean
    transientWrites: Boolean
    balanceWrites: Boolean
    callbacks: Boolean
    reentrantEntries: Boolean
    returnBytesOnSuccess: Int

    invariants {
      - persistentWrites == false
      - transientWrites == false
      - balanceWrites == false
      - callbacks == false
      - reentrantEntries == false
      - returnBytesOnSuccess == 32
    }
  }
}
