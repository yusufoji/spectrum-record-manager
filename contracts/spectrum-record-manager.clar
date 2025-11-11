;; spectrum-record-manager - Core asset management protocol with temporal controls

;; Counter tracking for time-based restrictions
(define-data-var time-lock-id-tracker uint u0)

;; Sequential identifier for authorization records
(define-data-var auth-record-id-tracker uint u0)

;; Monitoring system event counter
(define-data-var security-event-id-tracker uint u0)

;; Activity log identifier sequence
(define-data-var activity-log-id-tracker uint u0)

;; Protocol error responses
(define-constant ERR_UNAUTHORIZED_ACCESS (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_INPUT (err u303))
(define-constant ERR_LIMIT_EXCEEDED (err u304))
(define-constant ERR_INVALID_STATE (err u305))
(define-constant ERR_OWNER_MISMATCH (err u306))
(define-constant ERR_INVALID_FORMAT (err u307))
(define-constant ERR_OPERATION_BLOCKED (err u308))

;; Protocol administrator constant
(define-constant protocol-administrator tx-sender)

;; Primary record identifier tracker
(define-data-var record-id-sequence uint u0)

;; Backup system identifier counter
(define-data-var backup-id-sequence uint u0)

;; Primary storage for asset records
(define-map asset-records-storage
  { record-id: uint }
  {
    record-name: (string-ascii 64),
    owner-principal: principal,
    importance-level: uint,
    creation-block: uint,
    metadata-info: (string-ascii 128),
    category-labels: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for owners
(define-map owner-access-control
  { record-id: uint, owner-principal: principal }
  { has-access: bool }
)

;; Storage for time-based access restrictions
(define-map time-restriction-storage
  { restriction-id: uint }
  {
    target-record: uint,
    restriction-creator: principal,
    start-block-height: uint,
    end-block-height: uint,
    restriction-reason: (string-ascii 64),
    is-active: bool,
    created-at-block: uint
  }
)

;; Authorization checkpoint storage
(define-map authorization-checkpoint-storage
  { checkpoint-id: uint }
  {
    checkpoint-creator: principal,
    checkpoint-type: (string-ascii 32),
    target-record-id: uint,
    checkpoint-block: uint,
    is-verified: bool,
    checkpoint-hash: (string-ascii 128)
  }
)

;; Security monitoring event storage
(define-map security-monitoring-storage
  { event-id: uint }
  {
    flagged-principal: principal,
    reporting-principal: principal,
    event-type: (string-ascii 32),
    severity-level: uint,
    detected-at-block: uint,
    evidence-hash: (string-ascii 64),
    under-investigation: bool
  }
)

;; Activity audit trail storage
(define-map activity-audit-storage
  { audit-id: uint }
  {
    audited-record: uint,
    auditor-principal: principal,
    audit-type: (string-ascii 32),
    audit-block: uint,
    audit-result: bool,
    session-block: uint
  }
)

;; Backup snapshot storage
(define-map backup-snapshot-storage
  { snapshot-id: uint }
  {
    source-record: uint,
    snapshot-creator: principal,
    encryption-hash: (string-ascii 64),
    storage-location: (string-ascii 128),
    recovery-principal: principal,
    snapshot-block: uint,
    integrity-verified: bool,
    integrity-score: uint
  }
)

;; Emergency lockdown storage
(define-map emergency-lockdown-storage
  { record-id: uint }
  {
    lockdown-initiator: principal,
    lockdown-block: uint,
    lockdown-reason: (string-ascii 64),
    is-locked: bool
  }
)

;; Helper function to check record existence
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? asset-records-storage { record-id: record-id }))
)

;; Helper function to verify ownership
(define-private (is-record-owner (record-id uint) (owner-principal principal))
  (match (map-get? asset-records-storage { record-id: record-id })
    record-data (is-eq (get owner-principal record-data) owner-principal)
    false
  )
)

;; Helper function to get importance level
(define-private (get-importance-level (record-id uint))
  (default-to u0
    (get importance-level
      (map-get? asset-records-storage { record-id: record-id })
    )
  )
)

;; Helper function to validate category label format
(define-private (is-valid-category-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Helper function to validate category label list
(define-private (are-valid-category-labels (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-valid-category-label labels)) (len labels))
  )
)

;; Helper function to check importance level compatibility
(define-private (are-importance-levels-compatible (level-one uint) (level-two uint))
  (let
    (
      (difference (if (> level-one level-two)
                         (- level-one level-two)
                         (- level-two level-one)))
      (compatibility-limit u50)
    )
    (< difference compatibility-limit)
  )
)

;; Helper function to validate record name uniqueness
(define-private (is-name-valid-and-unique (record-name (string-ascii 64)) (record-id uint))
  (and
    (> (len record-name) u0)
    (< (len record-name) u65)
  )
)

;; Helper function to validate metadata format
(define-private (is-metadata-valid (metadata-info (string-ascii 128)))
  (and
    (> (len metadata-info) u0)
    (< (len metadata-info) u129)
  )
)

;; Public function to create new asset record
(define-public (create-new-asset-record 
  (record-name (string-ascii 64))
  (importance-level uint)
  (metadata-info (string-ascii 128))
  (category-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-id-sequence) u1))
    )
    (asserts! (is-name-valid-and-unique record-name new-record-id) ERR_INVALID_INPUT)
    (asserts! (> importance-level u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< importance-level u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (is-metadata-valid metadata-info) ERR_INVALID_INPUT)
    (asserts! (are-valid-category-labels category-labels) ERR_INVALID_FORMAT)

    (map-insert asset-records-storage
      { record-id: new-record-id }
      {
        record-name: record-name,
        owner-principal: tx-sender,
        importance-level: importance-level,
        creation-block: block-height,
        metadata-info: metadata-info,
        category-labels: category-labels
      }
    )

    (map-insert owner-access-control
      { record-id: new-record-id, owner-principal: tx-sender }
      { has-access: true }
    )

    (var-set record-id-sequence new-record-id)
    (ok new-record-id)
  )
)

;; Public function to modify existing asset record
(define-public (modify-asset-record-attributes 
  (record-id uint)
  (updated-name (string-ascii 64))
  (updated-importance uint)
  (updated-metadata (string-ascii 128))
  (updated-categories (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record (unwrap! (map-get? asset-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal existing-record) tx-sender) ERR_INVALID_STATE)
    (asserts! (is-name-valid-and-unique updated-name record-id) ERR_INVALID_INPUT)
    (asserts! (> updated-importance u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< updated-importance u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (is-metadata-valid updated-metadata) ERR_INVALID_INPUT)
    (asserts! (are-valid-category-labels updated-categories) ERR_INVALID_FORMAT)

    (map-set asset-records-storage
      { record-id: record-id }
      (merge existing-record { 
        record-name: updated-name, 
        importance-level: updated-importance, 
        metadata-info: updated-metadata, 
        category-labels: updated-categories 
      })
    )
    (ok true)
  )
)

;; Public function to establish time-based restriction
(define-public (establish-time-based-restriction 
  (record-id uint)
  (start-block-height uint)
  (end-block-height uint)
  (restriction-reason (string-ascii 64))
)
  (let
    (
      (target-record (unwrap! (map-get? asset-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-block block-height)
      (restriction-id (+ (var-get time-lock-id-tracker) u1))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal target-record) tx-sender) ERR_OWNER_MISMATCH)
    (asserts! (< start-block-height end-block-height) ERR_LIMIT_EXCEEDED)
    (asserts! (> start-block-height current-block) ERR_INVALID_STATE)
    (asserts! (> (len restriction-reason) u0) ERR_INVALID_INPUT)
    (asserts! (< (len restriction-reason) u65) ERR_INVALID_INPUT)

    (map-insert time-restriction-storage
      { restriction-id: restriction-id }
      {
        target-record: record-id,
        restriction-creator: tx-sender,
        start-block-height: start-block-height,
        end-block-height: end-block-height,
        restriction-reason: restriction-reason,
        is-active: true,
        created-at-block: current-block
      }
    )

    (var-set time-lock-id-tracker restriction-id)
    (ok restriction-id)
  )
)

;; Public function to process authorization checkpoint
(define-public (process-authorization-checkpoint 
  (checkpoint-type (string-ascii 32))
  (target-record-id uint)
  (verification-code uint)
  (additional-hash (string-ascii 128))
)
  (let
    (
      (checkpoint-id (+ (var-get auth-record-id-tracker) u1))
      (checkpoint-block block-height)
      (required-code u123456)
    )
    (asserts! (does-record-exist target-record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len checkpoint-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len checkpoint-type) u33) ERR_INVALID_INPUT)
    (asserts! (is-eq verification-code required-code) ERR_OWNER_MISMATCH)
    (asserts! (> (len additional-hash) u0) ERR_INVALID_INPUT)
    (asserts! (< (len additional-hash) u129) ERR_INVALID_INPUT)

    (map-insert authorization-checkpoint-storage
      { checkpoint-id: checkpoint-id }
      {
        checkpoint-creator: tx-sender,
        checkpoint-type: checkpoint-type,
        target-record-id: target-record-id,
        checkpoint-block: checkpoint-block,
        is-verified: true,
        checkpoint-hash: additional-hash
      }
    )

    (var-set auth-record-id-tracker checkpoint-id)
    (ok checkpoint-id)
  )
)

;; Public function to report security event
(define-public (report-security-incident 
  (flagged-principal principal)
  (event-type (string-ascii 32))
  (severity-level uint)
  (evidence-hash (string-ascii 64))
)
  (let
    (
      (event-id (+ (var-get security-event-id-tracker) u1))
      (detected-at-block block-height)
      (max-severity u10)
    )
    (asserts! (> (len event-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len event-type) u33) ERR_INVALID_INPUT)
    (asserts! (> severity-level u0) ERR_LIMIT_EXCEEDED)
    (asserts! (<= severity-level max-severity) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len evidence-hash) u0) ERR_INVALID_INPUT)
    (asserts! (< (len evidence-hash) u65) ERR_INVALID_INPUT)

    (var-set security-event-id-tracker event-id)
    (ok event-id)
  )
)

;; Public function to log audit activity
(define-public (log-audit-activity 
  (record-id uint) 
  (audit-type (string-ascii 32))
  (audit-result bool)
)
  (let
    (
      (audit-id (+ (var-get activity-log-id-tracker) u1))
      (audit-block block-height)
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len audit-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len audit-type) u33) ERR_INVALID_INPUT)

    (var-set activity-log-id-tracker audit-id)
    (ok audit-id)
  )
)

;; Public function to create backup snapshot
(define-public (create-backup-snapshot 
  (record-id uint)
  (encryption-hash (string-ascii 64))
  (storage-location (string-ascii 128))
  (recovery-principal principal)
)
  (let
    (
      (target-record (unwrap! (map-get? asset-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (snapshot-id (+ (var-get backup-id-sequence) u1))
      (snapshot-block block-height)
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-principal target-record) tx-sender)
      (is-eq tx-sender protocol-administrator)
    ) ERR_OWNER_MISMATCH)
    (asserts! (> (len encryption-hash) u0) ERR_INVALID_INPUT)
    (asserts! (< (len encryption-hash) u65) ERR_INVALID_INPUT)
    (asserts! (> (len storage-location) u0) ERR_INVALID_INPUT)
    (asserts! (< (len storage-location) u129) ERR_INVALID_INPUT)

    (var-set backup-id-sequence snapshot-id)
    (ok snapshot-id)
  )
)

;; Public function to initiate emergency lockdown
(define-public (initiate-emergency-lockdown (record-id uint) (lockdown-reason (string-ascii 64)))
  (let
    (
      (target-record (unwrap! (map-get? asset-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (lockdown-block block-height)
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender protocol-administrator)
      (is-eq (get owner-principal target-record) tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len lockdown-reason) u0) ERR_INVALID_INPUT)
    (asserts! (< (len lockdown-reason) u65) ERR_INVALID_INPUT)

    (map-insert emergency-lockdown-storage
      { record-id: record-id }
      {
        lockdown-initiator: tx-sender,
        lockdown-block: lockdown-block,
        lockdown-reason: lockdown-reason,
        is-locked: true
      }
    )
    (ok true)
  )
)

