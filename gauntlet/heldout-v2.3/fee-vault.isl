domain FeeVault {
  version: "1.0.0"

  behavior withdraw {
    input {
      amount: Int
    }
    pre {
      - paused() == false
      - amount <= balanceOf(caller)
    }
    post success {
      - balanceOf(caller) == old(balanceOf(caller)) - amount
      - totalAssets() == old(totalAssets()) - amount
    }
  }
}
