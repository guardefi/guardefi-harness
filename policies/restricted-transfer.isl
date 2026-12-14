domain Treasury {
  version: "1.0.0"

  behavior transfer {
    input {
      recipient: Address
      amount: Int
    }
    pre {
      - caller == owner()
      - enabled() == true
      - recipient != caller
      - amount <= balanceOf(caller)
    }
    post success {
      - balanceOf(caller) == old(balanceOf(caller)) - amount
      - balanceOf(recipient) == old(balanceOf(recipient)) + amount
    }
  }
}
