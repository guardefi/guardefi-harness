domain ProtocolAssuranceRelease {
  version: "1.0.0"

  entity ProductionRelease {
    capabilityInventoryVerified: Boolean
    developerWorkflowVerified: Boolean
    constitutionGenerationVerified: Boolean
    templateLibraryVerified: Boolean
    releaseCertificatesVerified: Boolean
    governanceVerified: Boolean
    transactionEffectsVerified: Boolean
    isolatedVerificationVerified: Boolean
    organizationAuthorityVerified: Boolean
    fleetVerified: Boolean
    continuousAssuranceVerified: Boolean
    auditorWorkflowVerified: Boolean
    evaluationCoverageReported: Boolean
    optionalRegistryVerified: Boolean
    commercialFulfillmentVerified: Boolean
    desktopWorkflowsVerified: Boolean
    trustBoundariesVerified: Boolean
    operationalRecoveryVerified: Boolean
    enforcementScopeVerified: Boolean
    treeAndContractBound: Boolean
  }

  invariants capabilityInventoryVerified {
    description: "Inventory and dependencies backed by reproducible evidence."
    scope: global
    - ProductionRelease.capabilityInventoryVerified == true
  }

  invariants developerWorkflowVerified {
    description: "Headless adoption, framework support, CI and evidence round trip verified."
    scope: global
    - ProductionRelease.developerWorkflowVerified == true
  }

  invariants constitutionGenerationVerified {
    description: "Generated rules have provenance, human approval and weakening detection."
    scope: global
    - ProductionRelease.constitutionGenerationVerified == true
  }

  invariants templateLibraryVerified {
    description: "All 17 versioned template families pass independent applicable checks."
    scope: global
    - ProductionRelease.templateLibraryVerified == true
  }

  invariants releaseCertificatesVerified {
    description: "Portable certificates bind obligations, evidence, freshness and actual subject."
    scope: global
    - ProductionRelease.releaseCertificatesVerified == true
  }

  invariants governanceVerified {
    description: "Safe and governance integrations preserve exact pre-sign review and authorization."
    scope: global
    - ProductionRelease.governanceVerified == true
  }

  invariants transactionEffectsVerified {
    description: "Approved sensitive operations match full atomic simulation and observed outcomes."
    scope: global
    - ProductionRelease.transactionEffectsVerified == true
  }

  invariants isolatedVerificationVerified {
    description: "Private runner infrastructure, queues, resource controls and isolation verified."
    scope: global
    - ProductionRelease.isolatedVerificationVerified == true
  }

  invariants organizationAuthorityVerified {
    description: "Federation, separation of duties, protected policies and audit verified."
    scope: global
    - ProductionRelease.organizationAuthorityVerified == true
  }

  invariants fleetVerified {
    description: "Each target chain and relevant independent state observation verified."
    scope: global
    - ProductionRelease.fleetVerified == true
  }

  invariants continuousAssuranceVerified {
    description: "Continuous monitoring distinguishes unavailable, changed and confirmed evidence."
    scope: global
    - ProductionRelease.continuousAssuranceVerified == true
  }

  invariants auditorWorkflowVerified {
    description: "External reviewer can map, sign and track a finding through releases."
    scope: global
    - ProductionRelease.auditorWorkflowVerified == true
  }

  invariants evaluationCoverageReported {
    description: "Evaluation corpus coverage, limitations and failures independently reported."
    scope: global
    - ProductionRelease.evaluationCoverageReported == true
  }

  invariants optionalRegistryVerified {
    description: "Registry consumers independently distinguish current, historical, stale and revoked evidence."
    scope: global
    - ProductionRelease.optionalRegistryVerified == true
  }

  invariants commercialFulfillmentVerified {
    description: "Billing and bounded compute work through merchant fulfillment independently of verdicts."
    scope: global
    - ProductionRelease.commercialFulfillmentVerified == true
  }

  invariants desktopWorkflowsVerified {
    description: "Desktop workspaces exercise their documented end-to-end production workflows."
    scope: global
    - ProductionRelease.desktopWorkflowsVerified == true
  }

  invariants trustBoundariesVerified {
    description: "Independent assessment covers authorization, isolation, freshness and partial failure."
    scope: global
    - ProductionRelease.trustBoundariesVerified == true
  }

  invariants operationalRecoveryVerified {
    description: "Self-hosted deployment and operational recovery demonstrated for the claimed scope."
    scope: global
    - ProductionRelease.operationalRecoveryVerified == true
  }

  invariants enforcementScopeVerified {
    description: "Any enabled on-chain enforcement has an independent review and governed recovery."
    scope: global
    - ProductionRelease.enforcementScopeVerified == true
  }

  invariants treeAndContractBound {
    description: "Release subject binds the exact Git tree and current protected policy."
    scope: global
    - ProductionRelease.treeAndContractBound == true
  }
}
