domain OrganizationReview {
  version: "1.0.0"
  entity Endorsement {
    reviewers: Int
    minimumReviewers: Int
    governors: Int
    minimumGovernors: Int
    participantsDistinct: Boolean
    subjectBound: Boolean
    policyCurrent: Boolean
    fresh: Boolean
    invariants {
      - reviewers >= minimumReviewers
      - governors >= minimumGovernors
      - participantsDistinct == true
      - subjectBound == true
      - policyCurrent == true
      - fresh == true
    }
  }
}
