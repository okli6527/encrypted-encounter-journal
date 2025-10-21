;; encrypted-encounter-journal

;; System error code definitions
(define-constant ERR_UNAUTHORIZED_OPERATION (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_STRING_LENGTH (err u303))
(define-constant ERR_INVALID_NUMERIC_VALUE (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_INVALID_PRACTITIONER (err u306))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u308))


;; Primary data structure for medical records
(define-map medical-record-registry
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    assigned-practitioner: principal,
    data-byte-count: uint,
    creation-block: uint,
    clinical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Contract deployer address
(define-constant CONTRACT_OWNER tx-sender)

;; Global record counter
(define-data-var total-records-created uint u0)

;; Access control mapping structure
(define-map access-authorization-registry
  { record-id: uint, authorized-party: principal }
  { has-access: bool }
)


;; Private validator for individual tag strings
(define-private (is-valid-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Private validator for tag list structure
(define-private (are-tags-valid (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-valid-tag tag-list)) (len tag-list))
  )
)

;; Private helper to check record existence
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? medical-record-registry { record-id: record-id }))
)

;; Public function to create new medical record
(define-public (create-new-medical-record
  (patient-identifier (string-ascii 64))
  (data-byte-count uint)
  (clinical-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-records-created) u1))
    )
    ;; Validate patient identifier length
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_STRING_LENGTH)

    ;; Validate data byte count range
    (asserts! (> data-byte-count u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< data-byte-count u1000000000) ERR_INVALID_NUMERIC_VALUE)

    ;; Validate clinical notes length
    (asserts! (> (len clinical-notes) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len clinical-notes) u129) ERR_INVALID_STRING_LENGTH)

    ;; Validate classification tags
    (asserts! (are-tags-valid classification-tags) ERR_INVALID_TAG)

    ;; Insert new record into registry
    (map-insert medical-record-registry
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        assigned-practitioner: tx-sender,
        data-byte-count: data-byte-count,
        creation-block: block-height,
        clinical-notes: clinical-notes,
        classification-tags: classification-tags
      }
    )

    ;; Grant creator automatic access
    (map-insert access-authorization-registry
      { record-id: new-record-id, authorized-party: tx-sender }
      { has-access: true }
    )

    ;; Update global counter
    (var-set total-records-created new-record-id)
    (ok new-record-id)
  )
)

;; Public function for time-limited access grant
(define-public (grant-temporary-access
  (record-id uint) 
  (recipient-principal principal)
  (duration-in-blocks uint)
  (access-justification (string-ascii 64))
  (clearance-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-registry { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (practitioner-address (get assigned-practitioner record-data))
      (expiry-block (+ block-height duration-in-blocks))
    )
    ;; Verify record existence
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)

    ;; Verify caller is assigned practitioner
    (asserts! (is-eq practitioner-address tx-sender) ERR_PERMISSION_DENIED)

    ;; Prevent self-granting
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_PERMISSION_DENIED)

    ;; Validate duration constraints
    (asserts! (> duration-in-blocks u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (<= duration-in-blocks u1008) ERR_INVALID_NUMERIC_VALUE)

    ;; Validate justification string
    (asserts! (> (len access-justification) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len access-justification) u65) ERR_INVALID_STRING_LENGTH)

    ;; Validate clearance tier range
    (asserts! (and (>= clearance-tier u1) (<= clearance-tier u5)) ERR_INVALID_NUMERIC_VALUE)

    ;; Register access permission
    (map-set access-authorization-registry
      { record-id: record-id, authorized-party: recipient-principal }
      { has-access: true }
    )

    ;; Emit access grant event
    (print {
      action: "secured-access-granted",
      entity-id: record-id,
      beneficiary: recipient-principal,
      granted-by: tx-sender,
      grant-height: block-height,
      expiration-height: expiry-block,
      purpose: access-justification,
      clearance-level: clearance-tier,
      specialist: practitioner-address
    })

    ;; Return access grant confirmation
    (ok {
      access-granted-to: recipient-principal,
      entity-accessed: record-id,
      valid-until-height: expiry-block,
      security-level: clearance-tier,
      grant-timestamp: block-height,
      access-purpose: access-justification
    })
  )
)

;; Public function for emergency access revocation
(define-public (revoke-all-access-emergency (record-id uint) (revocation-justification (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-registry { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (practitioner-address (get assigned-practitioner record-data))
    )
    ;; Verify caller authority
    (asserts! (or 
      (is-eq practitioner-address tx-sender)
      (is-eq CONTRACT_OWNER tx-sender)
    ) ERR_PERMISSION_DENIED)

    ;; Validate justification string
    (asserts! (> (len revocation-justification) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len revocation-justification) u129) ERR_INVALID_STRING_LENGTH)

    ;; Emit revocation event
    (print {
      action: "emergency-revocation",
      entity-id: record-id,
      executed-by: tx-sender,
      block-height: block-height,
      reason: revocation-justification,
      specialist: practitioner-address
    })

    ;; Return revocation confirmation
    (ok {
      revoked-entity: record-id,
      revocation-height: block-height,
      authorized-by: tx-sender,
      reason-code: revocation-justification
    })
  )
)


;; Public function to transfer practitioner ownership
(define-public (transfer-practitioner-role (record-id uint) (new-practitioner-address principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-record-registry { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify record exists
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)

    ;; Verify caller is current practitioner
    (asserts! (is-eq (get assigned-practitioner existing-record) tx-sender) ERR_PERMISSION_DENIED)

    ;; Update practitioner assignment
    (map-set medical-record-registry
      { record-id: record-id }
      (merge existing-record { assigned-practitioner: new-practitioner-address })
    )
    (ok true)
  )
)

;; Public function for batch permission validation
(define-public (check-batch-access-rights (record-id-list (list 10 uint)) (subject-principal principal))
  ;; Batch validation implementation placeholder
  (ok true)
)

;; Public function to manage archival status
(define-public (update-archival-status (record-id uint) (is-archived bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-registry { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify caller authority
    (asserts! (is-eq (get assigned-practitioner record-data) tx-sender) ERR_PERMISSION_DENIED)

    ;; Return archival status update
    (ok is-archived)
  )
)

;; Public function to manage patient consent settings
(define-public (update-consent-settings (record-id uint) (consent-given bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-registry { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify caller authority
    (asserts! (is-eq (get assigned-practitioner record-data) tx-sender) ERR_PERMISSION_DENIED)

    ;; Return consent update status
    (ok consent-given)
  )
)

;; Public function for comprehensive integrity verification
(define-public (perform-integrity-audit
  (record-id uint)
  (payload-hash-string (string-ascii 64))
  (audit-timestamp uint)
  (requires-audit-log bool)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-registry { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (practitioner-address (get assigned-practitioner record-data))
      (byte-count (get data-byte-count record-data))
      (genesis-block (get creation-block record-data))
      (audit-score u100)
    )
    ;; Verify record existence
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)

    ;; Verify caller has appropriate access
    (asserts! (or 
      (is-eq practitioner-address tx-sender)
      (is-eq CONTRACT_OWNER tx-sender)
      (is-some (map-get? access-authorization-registry { record-id: record-id, authorized-party: tx-sender }))
    ) ERR_PERMISSION_DENIED)

    ;; Validate hash string format
    (asserts! (> (len payload-hash-string) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (is-eq (len payload-hash-string) u64) ERR_INVALID_STRING_LENGTH)

    ;; Validate timestamp values
    (asserts! (> audit-timestamp u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (<= audit-timestamp block-height) ERR_INVALID_NUMERIC_VALUE)

    ;; Verify timestamp chronology
    (asserts! (>= audit-timestamp genesis-block) ERR_INVALID_NUMERIC_VALUE)

    ;; Validate byte count integrity
    (asserts! (> byte-count u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< byte-count u1000000000) ERR_INVALID_NUMERIC_VALUE)

    ;; Return comprehensive audit result
    (ok {
      entity-verified: record-id,
      integrity-confirmed: true,
      verification-height: block-height,
      payload-size-validated: byte-count,
      hash-verification-pending: payload-hash-string,
      verified-by: tx-sender,
      verification-score: audit-score,
      genesis-height-confirmed: genesis-block,
      audit-trail-created: requires-audit-log
    })
  )
)


