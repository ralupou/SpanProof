;; SpanProof - Cross-Chain Bridge Operator Evaluation Contract
;; Evaluates bridge operators on security audit cadence, TVL handling,
;; and exploit-response track records.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-ALREADY-REGISTERED   (err u101))
(define-constant ERR-NOT-REGISTERED       (err u102))
(define-constant ERR-INVALID-SCORE        (err u103))
(define-constant ERR-INVALID-PARAM        (err u104))
(define-constant ERR-AUDIT-NOT-FOUND      (err u105))
(define-constant ERR-EXPLOIT-NOT-FOUND    (err u106))
(define-constant ERR-ALREADY-RESOLVED     (err u107))
(define-constant ERR-NOT-REVIEWER         (err u108))
(define-constant ERR-DUPLICATE-AUDIT      (err u109))

;; Score bounds (0-100)
(define-constant MAX-SCORE u100)
(define-constant MIN-SCORE u0)

;; Audit cadence thresholds (in Stacks blocks)
;; ~1 year  = 52560 blocks  (10 min block time)
;; ~6 months = 26280 blocks
;; ~3 months = 13140 blocks
(define-constant AUDIT-CADENCE-EXCELLENT  u13140)
(define-constant AUDIT-CADENCE-GOOD       u26280)
(define-constant AUDIT-CADENCE-ACCEPTABLE u52560)

;; Response time thresholds (in blocks) after exploit report
;; ~24 hours  = 144 blocks
;; ~72 hours  = 432 blocks
;; ~1 week    = 1008 blocks
(define-constant RESPONSE-EXCELLENT  u144)
(define-constant RESPONSE-GOOD       u432)
(define-constant RESPONSE-ACCEPTABLE u1008)

;; Weight basis points (must sum to 10000)
(define-constant WEIGHT-AUDIT-CADENCE    u3500)  ;; 35%
(define-constant WEIGHT-TVL-HANDLING     u3000)  ;; 30%
(define-constant WEIGHT-EXPLOIT-RESPONSE u3500)  ;; 35%

;; TVL tier thresholds (in micro-STX equivalent, 6 decimals)
(define-constant TVL-TIER-1 u1000000000000)    ;; 1,000,000 units
(define-constant TVL-TIER-2 u10000000000000)   ;; 10,000,000 units
(define-constant TVL-TIER-3 u100000000000000)  ;; 100,000,000 units

;; ============================================================
;; DATA MAPS AND VARS
;; ============================================================

;; Registered reviewers who can submit evaluations
(define-map reviewers
  { reviewer: principal }
  { active: bool, added-at-block: uint }
)

;; Bridge operator registry
(define-map bridge-operators
  { operator: principal }
  {
    name:              (string-ascii 64),
    registered-at:     uint,
    active:            bool,
    audit-score:       uint,
    tvl-score:         uint,
    exploit-score:     uint,
    composite-score:   uint,
    total-audits:      uint,
    total-exploits:    uint,
    open-exploits:     uint,
    current-tvl:       uint,
    peak-tvl:          uint,
    last-updated:      uint
  }
)

;; Audit records indexed by audit-id
(define-map audit-records
  { audit-id: uint }
  {
    operator:        principal,
    auditor-name:    (string-ascii 64),
    audit-firm:      (string-ascii 64),
    findings-count:  uint,
    critical-count:  uint,
    high-count:      uint,
    medium-count:    uint,
    low-count:       uint,
    all-resolved:    bool,
    submitted-at:    uint,
    submitted-by:    principal
  }
)

;; Exploit records indexed by exploit-id
(define-map exploit-records
  { exploit-id: uint }
  {
    operator:         principal,
    description:      (string-ascii 256),
    amount-lost:      uint,
    reported-at:      uint,
    responded-at:     uint,
    resolved-at:      uint,
    response-blocks:  uint,
    resolve-blocks:   uint,
    is-responded:     bool,
    is-resolved:      bool,
    reported-by:      principal
  }
)

;; Operator audit index: track latest audit block per operator
(define-map operator-last-audit
  { operator: principal }
  { audit-id: uint, audit-block: uint }
)

(define-data-var next-audit-id   uint u1)
(define-data-var next-exploit-id uint u1)
(define-data-var total-operators uint u0)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-active-reviewer (addr principal))
  (match (map-get? reviewers { reviewer: addr })
    entry (get active entry)
    false
  )
)

(define-private (is-authorized)
  (or (is-owner) (is-active-reviewer tx-sender))
)

;; Clamp a uint to [0, 100]
(define-private (clamp-score (raw uint))
  (if (> raw MAX-SCORE) MAX-SCORE raw)
)

;; Calculate weighted composite score from three sub-scores
(define-private (calc-composite (a-score uint) (t-score uint) (e-score uint))
  (let (
    (weighted-a (/ (* a-score WEIGHT-AUDIT-CADENCE)    u10000))
    (weighted-t (/ (* t-score WEIGHT-TVL-HANDLING)     u10000))
    (weighted-e (/ (* e-score WEIGHT-EXPLOIT-RESPONSE) u10000))
  )
    (clamp-score (+ weighted-a (+ weighted-t weighted-e)))
  )
)

;; Score audit cadence based on blocks since last audit
;; Returns 0-100
(define-private (score-cadence (blocks-since-last uint) (has-prior-audit bool))
  (if (not has-prior-audit)
    u0
    (if (<= blocks-since-last AUDIT-CADENCE-EXCELLENT)
      u100
      (if (<= blocks-since-last AUDIT-CADENCE-GOOD)
        u75
        (if (<= blocks-since-last AUDIT-CADENCE-ACCEPTABLE)
          u40
          u10
        )
      )
    )
  )
)

;; Score audit quality based on findings severity
(define-private (score-audit-quality (critical uint) (high uint) (all-resolved bool))
  (let (
    (deduction (+ (* critical u15) (* high u7)))
    (resolution-bonus (if all-resolved u10 u0))
    (raw (if (>= deduction u90)
           u0
           (+ (- u90 deduction) resolution-bonus)
         ))
  )
    (clamp-score raw)
  )
)

;; Score TVL handling: higher TVL + retention + low exploit count = higher score
(define-private (score-tvl (current-tvl uint) (peak-tvl uint) (total-exploits uint))
  (let (
    (base-score
      (if (>= current-tvl TVL-TIER-3)
        u90
        (if (>= current-tvl TVL-TIER-2)
          u75
          (if (>= current-tvl TVL-TIER-1)
            u55
            u30
          )
        )
      )
    )
    ;; Retention factor: current / peak as a percentage
    (retention-factor
      (if (is-eq peak-tvl u0)
        u100
        (/ (* current-tvl u100) peak-tvl)
      )
    )
    ;; Penalize per exploit incident
    (exploit-deduction (* total-exploits u5))
    (adjusted
      (if (>= exploit-deduction base-score)
        u0
        (- base-score exploit-deduction)
      )
    )
    (final (/ (* adjusted retention-factor) u100))
  )
    (clamp-score final)
  )
)

;; Score exploit response speed; no exploits = perfect 100
(define-private (score-exploit-response (response-blocks uint) (open-exploits uint) (total-exploits uint))
  (if (is-eq total-exploits u0)
    u100
    (let (
      (speed-score
        (if (is-eq response-blocks u0)
          u0
          (if (<= response-blocks RESPONSE-EXCELLENT)
            u100
            (if (<= response-blocks RESPONSE-GOOD)
              u70
              (if (<= response-blocks RESPONSE-ACCEPTABLE)
                u40
                u10
              )
            )
          )
        )
      )
      ;; Penalize open (unresolved) exploits heavily
      (open-penalty (* open-exploits u20))
      (final
        (if (>= open-penalty speed-score)
          u0
          (- speed-score open-penalty)
        )
      )
    )
      (clamp-score final)
    )
  )
)

;; ============================================================
;; ADMIN FUNCTIONS
;; ============================================================

;; Add a trusted reviewer
(define-public (add-reviewer (reviewer principal))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? reviewers { reviewer: reviewer })) ERR-ALREADY-REGISTERED)
    (map-set reviewers
      { reviewer: reviewer }
      { active: true, added-at-block: stacks-block-height }
    )
    (ok true)
  )
)

;; Deactivate a reviewer
(define-public (remove-reviewer (reviewer principal))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (match (map-get? reviewers { reviewer: reviewer })
      entry
        (begin
          (map-set reviewers
            { reviewer: reviewer }
            (merge entry { active: false })
          )
          (ok true)
        )
      ERR-NOT-REVIEWER
    )
  )
)

;; ============================================================
;; OPERATOR REGISTRATION
;; ============================================================

;; Register a new bridge operator
(define-public (register-operator (operator principal) (name (string-ascii 64)))
  (begin
    (asserts! (is-authorized) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? bridge-operators { operator: operator })) ERR-ALREADY-REGISTERED)
    (asserts! (> (len name) u0) ERR-INVALID-PARAM)
    (map-set bridge-operators
      { operator: operator }
      {
        name:              name,
        registered-at:     stacks-block-height,
        active:            true,
        audit-score:       u0,
        tvl-score:         u0,
        exploit-score:     u100,
        composite-score:   u0,
        total-audits:      u0,
        total-exploits:    u0,
        open-exploits:     u0,
        current-tvl:       u0,
        peak-tvl:          u0,
        last-updated:      stacks-block-height
      }
    )
    (var-set total-operators (+ (var-get total-operators) u1))
    (ok true)
  )
)

;; Deactivate a registered operator
(define-public (deactivate-operator (operator principal))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (match (map-get? bridge-operators { operator: operator })
      entry
        (begin
          (map-set bridge-operators
            { operator: operator }
            (merge entry { active: false, last-updated: stacks-block-height })
          )
          (ok true)
        )
      ERR-NOT-REGISTERED
    )
  )
)

;; ============================================================
;; TVL UPDATES
;; ============================================================

;; Update current TVL for an operator; recalculates TVL and composite scores
(define-public (update-tvl (operator principal) (new-tvl uint))
  (begin
    (asserts! (is-authorized) ERR-NOT-AUTHORIZED)
    (match (map-get? bridge-operators { operator: operator })
      entry
        (let (
          (new-peak (if (> new-tvl (get peak-tvl entry)) new-tvl (get peak-tvl entry)))
          (t-score (score-tvl new-tvl new-peak (get total-exploits entry)))
          (new-composite (calc-composite
                           (get audit-score entry)
                           t-score
                           (get exploit-score entry)))
        )
          (map-set bridge-operators
            { operator: operator }
            (merge entry {
              current-tvl:     new-tvl,
              peak-tvl:        new-peak,
              tvl-score:       t-score,
              composite-score: new-composite,
              last-updated:    stacks-block-height
            })
          )
          (ok true)
        )
      ERR-NOT-REGISTERED
    )
  )
)

;; ============================================================
;; AUDIT SUBMISSION
;; ============================================================

;; Submit a security audit for an operator
(define-public (submit-audit
    (operator       principal)
    (auditor-name   (string-ascii 64))
    (audit-firm     (string-ascii 64))
    (findings-count uint)
    (critical-count uint)
    (high-count     uint)
    (medium-count   uint)
    (low-count      uint)
    (all-resolved   bool))
  (begin
    (asserts! (is-authorized) ERR-NOT-AUTHORIZED)
    (asserts! (is-some (map-get? bridge-operators { operator: operator })) ERR-NOT-REGISTERED)
    (asserts! (> (len auditor-name) u0) ERR-INVALID-PARAM)
    (asserts! (>= findings-count (+ critical-count (+ high-count (+ medium-count low-count)))) ERR-INVALID-PARAM)
    (let (
      (audit-id (var-get next-audit-id))
      (entry (unwrap! (map-get? bridge-operators { operator: operator }) ERR-NOT-REGISTERED))
      (quality-score (score-audit-quality critical-count high-count all-resolved))
      (blocks-since-last
        (match (map-get? operator-last-audit { operator: operator })
          last-info (- stacks-block-height (get audit-block last-info))
          u999999
        )
      )
      ;; Blend cadence (60%) with quality (40%) for the audit sub-score
      (cadence-component (/ (* (score-cadence blocks-since-last true) u60) u100))
      (quality-component (/ (* quality-score u40) u100))
      (new-audit-score (clamp-score (+ cadence-component quality-component)))
      (new-composite (calc-composite
                       new-audit-score
                       (get tvl-score entry)
                       (get exploit-score entry)))
    )
      (map-set audit-records
        { audit-id: audit-id }
        {
          operator:        operator,
          auditor-name:    auditor-name,
          audit-firm:      audit-firm,
          findings-count:  findings-count,
          critical-count:  critical-count,
          high-count:      high-count,
          medium-count:    medium-count,
          low-count:       low-count,
          all-resolved:    all-resolved,
          submitted-at:    stacks-block-height,
          submitted-by:    tx-sender
        }
      )
      (map-set operator-last-audit
        { operator: operator }
        { audit-id: audit-id, audit-block: stacks-block-height }
      )
      (map-set bridge-operators
        { operator: operator }
        (merge entry {
          total-audits:    (+ (get total-audits entry) u1),
          audit-score:     new-audit-score,
          composite-score: new-composite,
          last-updated:    stacks-block-height
        })
      )
      (var-set next-audit-id (+ audit-id u1))
      (ok audit-id)
    )
  )
)

;; ============================================================
;; EXPLOIT REPORTING AND RESPONSE
;; ============================================================

;; Report a new exploit incident
(define-public (report-exploit
    (operator    principal)
    (description (string-ascii 256))
    (amount-lost uint))
  (begin
    (asserts! (is-authorized) ERR-NOT-AUTHORIZED)
    (asserts! (is-some (map-get? bridge-operators { operator: operator })) ERR-NOT-REGISTERED)
    (asserts! (> (len description) u0) ERR-INVALID-PARAM)
    (let (
      (exploit-id (var-get next-exploit-id))
      (entry (unwrap! (map-get? bridge-operators { operator: operator }) ERR-NOT-REGISTERED))
      (new-open  (+ (get open-exploits entry) u1))
      (new-total (+ (get total-exploits entry) u1))
      (new-exploit-score (score-exploit-response u0 new-open new-total))
      (new-composite (calc-composite
                       (get audit-score entry)
                       (get tvl-score entry)
                       new-exploit-score))
    )
      (map-set exploit-records
        { exploit-id: exploit-id }
        {
          operator:         operator,
          description:      description,
          amount-lost:      amount-lost,
          reported-at:      stacks-block-height,
          responded-at:     u0,
          resolved-at:      u0,
          response-blocks:  u0,
          resolve-blocks:   u0,
          is-responded:     false,
          is-resolved:      false,
          reported-by:      tx-sender
        }
      )
      (map-set bridge-operators
        { operator: operator }
        (merge entry {
          total-exploits:  new-total,
          open-exploits:   new-open,
          exploit-score:   new-exploit-score,
          composite-score: new-composite,
          last-updated:    stacks-block-height
        })
      )
      (var-set next-exploit-id (+ exploit-id u1))
      (ok exploit-id)
    )
  )
)

;; Record that an operator has responded/begun mitigation for an exploit
(define-public (record-exploit-response (exploit-id uint))
  (begin
    (asserts! (is-authorized) ERR-NOT-AUTHORIZED)
    (match (map-get? exploit-records { exploit-id: exploit-id })
      record
        (begin
          (asserts! (not (get is-responded record)) ERR-ALREADY-RESOLVED)
          (let (
            (response-blocks (- stacks-block-height (get reported-at record)))
            (operator (get operator record))
            (entry (unwrap! (map-get? bridge-operators { operator: operator }) ERR-NOT-REGISTERED))
            (new-exploit-score (score-exploit-response
                                 response-blocks
                                 (get open-exploits entry)
                                 (get total-exploits entry)))
            (new-composite (calc-composite
                             (get audit-score entry)
                             (get tvl-score entry)
                             new-exploit-score))
          )
            (map-set exploit-records
              { exploit-id: exploit-id }
              (merge record {
                responded-at:    stacks-block-height,
                response-blocks: response-blocks,
                is-responded:    true
              })
            )
            (map-set bridge-operators
              { operator: operator }
              (merge entry {
                exploit-score:   new-exploit-score,
                composite-score: new-composite,
                last-updated:    stacks-block-height
              })
            )
            (ok response-blocks)
          )
        )
      ERR-EXPLOIT-NOT-FOUND
    )
  )
)

;; Mark an exploit as fully resolved, reducing the open-exploit count
(define-public (resolve-exploit (exploit-id uint))
  (begin
    (asserts! (is-authorized) ERR-NOT-AUTHORIZED)
    (match (map-get? exploit-records { exploit-id: exploit-id })
      record
        (begin
          (asserts! (not (get is-resolved record)) ERR-ALREADY-RESOLVED)
          (let (
            (resolve-blocks (- stacks-block-height (get reported-at record)))
            (operator (get operator record))
            (entry (unwrap! (map-get? bridge-operators { operator: operator }) ERR-NOT-REGISTERED))
            (new-open (if (> (get open-exploits entry) u0)
                        (- (get open-exploits entry) u1)
                        u0))
            (new-exploit-score (score-exploit-response
                                 (get response-blocks record)
                                 new-open
                                 (get total-exploits entry)))
            (new-composite (calc-composite
                             (get audit-score entry)
                             (get tvl-score entry)
                             new-exploit-score))
          )
            (map-set exploit-records
              { exploit-id: exploit-id }
              (merge record {
                resolved-at:    stacks-block-height,
                resolve-blocks: resolve-blocks,
                is-resolved:    true
              })
            )
            (map-set bridge-operators
              { operator: operator }
              (merge entry {
                open-exploits:   new-open,
                exploit-score:   new-exploit-score,
                composite-score: new-composite,
                last-updated:    stacks-block-height
              })
            )
            (ok resolve-blocks)
          )
        )
      ERR-EXPLOIT-NOT-FOUND
    )
  )
)

;; ============================================================
;; MANUAL SCORE OVERRIDE
;; ============================================================

;; Owner can adjust individual sub-scores based on off-chain evidence
(define-public (override-scores
    (operator    principal)
    (audit-score uint)
    (tvl-score   uint)
    (expl-score  uint))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-some (map-get? bridge-operators { operator: operator })) ERR-NOT-REGISTERED)
    (asserts! (<= audit-score MAX-SCORE) ERR-INVALID-SCORE)
    (asserts! (<= tvl-score   MAX-SCORE) ERR-INVALID-SCORE)
    (asserts! (<= expl-score  MAX-SCORE) ERR-INVALID-SCORE)
    (let (
      (entry (unwrap! (map-get? bridge-operators { operator: operator }) ERR-NOT-REGISTERED))
      (new-composite (calc-composite audit-score tvl-score expl-score))
    )
      (map-set bridge-operators
        { operator: operator }
        (merge entry {
          audit-score:     audit-score,
          tvl-score:       tvl-score,
          exploit-score:   expl-score,
          composite-score: new-composite,
          last-updated:    stacks-block-height
        })
      )
      (ok new-composite)
    )
  )
)

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

;; Full operator profile
(define-read-only (get-operator (operator principal))
  (map-get? bridge-operators { operator: operator })
)

;; Composite score only
(define-read-only (get-composite-score (operator principal))
  (match (map-get? bridge-operators { operator: operator })
    entry (ok (get composite-score entry))
    ERR-NOT-REGISTERED
  )
)

;; Detailed score breakdown
(define-read-only (get-score-breakdown (operator principal))
  (match (map-get? bridge-operators { operator: operator })
    entry
      (ok {
        audit-score:     (get audit-score entry),
        tvl-score:       (get tvl-score entry),
        exploit-score:   (get exploit-score entry),
        composite-score: (get composite-score entry),
        total-audits:    (get total-audits entry),
        total-exploits:  (get total-exploits entry),
        open-exploits:   (get open-exploits entry)
      })
    ERR-NOT-REGISTERED
  )
)

;; Audit record by ID
(define-read-only (get-audit (audit-id uint))
  (map-get? audit-records { audit-id: audit-id })
)

;; Exploit record by ID
(define-read-only (get-exploit (exploit-id uint))
  (map-get? exploit-records { exploit-id: exploit-id })
)

;; Latest audit pointer for an operator
(define-read-only (get-last-audit-info (operator principal))
  (map-get? operator-last-audit { operator: operator })
)

;; Check reviewer status
(define-read-only (is-reviewer (addr principal))
  (is-active-reviewer addr)
)

;; Total registered operators
(define-read-only (get-total-operators)
  (var-get total-operators)
)

;; Next audit ID (useful for front-end indexing)
(define-read-only (get-next-audit-id)
  (var-get next-audit-id)
)

;; Next exploit ID
(define-read-only (get-next-exploit-id)
  (var-get next-exploit-id)
)

;; Simulate a composite score without writing any state
(define-read-only (simulate-composite
    (a-score uint)
    (t-score uint)
    (e-score uint))
  (calc-composite
    (clamp-score a-score)
    (clamp-score t-score)
    (clamp-score e-score))
)

;; Convert a composite score to a letter grade
(define-read-only (get-grade (composite uint))
  (if (>= composite u90)
    "A"
    (if (>= composite u75)
      "B"
      (if (>= composite u60)
        "C"
        (if (>= composite u40)
          "D"
          "F"
        )
      )
    )
  )
)

;; Full evaluation summary for an operator
(define-read-only (get-evaluation-summary (operator principal))
  (match (map-get? bridge-operators { operator: operator })
    entry
      (ok {
        name:            (get name entry),
        active:          (get active entry),
        composite-score: (get composite-score entry),
        grade:           (get-grade (get composite-score entry)),
        audit-score:     (get audit-score entry),
        tvl-score:       (get tvl-score entry),
        exploit-score:   (get exploit-score entry),
        total-audits:    (get total-audits entry),
        total-exploits:  (get total-exploits entry),
        open-exploits:   (get open-exploits entry),
        current-tvl:     (get current-tvl entry),
        peak-tvl:        (get peak-tvl entry),
        last-updated:    (get last-updated entry)
      })
    ERR-NOT-REGISTERED
  )
)
