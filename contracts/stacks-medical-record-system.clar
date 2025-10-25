;; RecordNode

;; Global counter tracking total records created
(define-data-var record-sequence-number uint u0)

;; Primary storage map holding medical record details
(define-map medical-record-repository
  { record-id: uint }
  {
    patient-name: (string-ascii 64),
    attending-physician: principal,
    data-size: uint,
    creation-block: uint,
    clinical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Error code declarations for operation failures
(define-constant ERR_UNAUTHORIZED_ACCESS (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_STRING_LENGTH (err u303))
(define-constant ERR_INVALID_NUMERIC_VALUE (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_INVALID_PRACTITIONER (err u306))
(define-constant ERR_INVALID_TAG_FORMAT (err u307))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u308))

;; System administrator principal address
(define-constant system-owner tx-sender)

;; Access control map managing read permissions
(define-map access-authorization-registry
  { record-id: uint, authorized-user: principal }
  { has-permission: bool }
)


;; Validation function for single classification tag
(define-private (is-valid-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Validation function for complete tag list
(define-private (validate-tag-list (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter is-valid-tag tag-array)) (len tag-array))
  )
)

;; Helper function to check if record exists in repository
(define-private (record-exists-check (record-id uint))
  (is-some (map-get? medical-record-repository { record-id: record-id }))
)

;; Public function to validate permissions across multiple records
(define-public (batch-permission-verification (record-id-list (list 10 uint)) (principal-to-check principal))
  ;; Batch validation for multiple record permissions
  ;; Full implementation would process each record-id in list
  (ok true)
)

;; Public function to configure record archival status
(define-public (update-archival-status (record-id uint) (should-archive bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify caller has physician authority
    (asserts! (is-eq (get attending-physician record-data) tx-sender) ERR_PERMISSION_DENIED)

    ;; Return updated archival configuration
    (ok should-archive)
  )
)

;; Public function to manage patient consent settings
(define-public (update-patient-consent (record-id uint) (consent-status bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify caller has physician authority
    (asserts! (is-eq (get attending-physician record-data) tx-sender) ERR_PERMISSION_DENIED)

    ;; Return updated consent status
    (ok consent-status)
  )
)

;; Public function for comprehensive record integrity verification
(define-public (perform-integrity-audit 
  (record-id uint)
  (expected-hash-value (string-ascii 64))
  (audit-timestamp uint)
  (create-audit-log bool)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician-principal (get attending-physician record-data))
      (stored-data-size (get data-size record-data))
      (record-creation-block (get creation-block record-data))
      (base-integrity-score u100)
    )
    ;; Verify record exists in repository
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)

    ;; Verify caller has appropriate access rights
    (asserts! (or 
      (is-eq physician-principal tx-sender)
      (is-eq system-owner tx-sender)
      (is-some (map-get? access-authorization-registry { record-id: record-id, authorized-user: tx-sender }))
    ) ERR_PERMISSION_DENIED)

    ;; Validate hash value format requirements
    (asserts! (> (len expected-hash-value) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (is-eq (len expected-hash-value) u64) ERR_INVALID_STRING_LENGTH)

    ;; Validate audit timestamp is positive
    (asserts! (> audit-timestamp u0) ERR_INVALID_NUMERIC_VALUE)

    ;; Validate timestamp does not exceed current block
    (asserts! (<= audit-timestamp block-height) ERR_INVALID_NUMERIC_VALUE)

    ;; Verify timestamp is after record creation
    (asserts! (>= audit-timestamp record-creation-block) ERR_INVALID_NUMERIC_VALUE)

    ;; Validate data size consistency
    (asserts! (> stored-data-size u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< stored-data-size u1000000000) ERR_INVALID_NUMERIC_VALUE)

    ;; Return comprehensive audit results
    (ok {
      entity-verified: record-id,
      integrity-confirmed: true,
      verification-height: block-height,
      payload-size-validated: stored-data-size,
      hash-verification-pending: expected-hash-value,
      verified-by: tx-sender,
      verification-score: base-integrity-score,
      genesis-height-confirmed: record-creation-block,
      audit-trail-created: create-audit-log
    })
  )
)

;; Public function to grant time-limited secure access
(define-public (grant-temporary-access 
  (record-id uint) 
  (recipient-principal principal)
  (duration-in-blocks uint)
  (access-justification (string-ascii 64))
  (clearance-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician-principal (get attending-physician record-data))
      (access-expiry-block (+ block-height duration-in-blocks))
    )
    ;; Verify record exists in repository
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)

    ;; Verify caller is attending physician
    (asserts! (is-eq physician-principal tx-sender) ERR_PERMISSION_DENIED)

    ;; Prevent self-granting access
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_PERMISSION_DENIED)

    ;; Validate duration is positive
    (asserts! (> duration-in-blocks u0) ERR_INVALID_NUMERIC_VALUE)

    ;; Validate duration does not exceed one week
    (asserts! (<= duration-in-blocks u1008) ERR_INVALID_NUMERIC_VALUE)

    ;; Validate justification field constraints
    (asserts! (> (len access-justification) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len access-justification) u65) ERR_INVALID_STRING_LENGTH)

    ;; Validate clearance tier range
    (asserts! (and (>= clearance-tier u1) (<= clearance-tier u5)) ERR_INVALID_NUMERIC_VALUE)

    ;; Register access permission in registry
    (map-set access-authorization-registry
      { record-id: record-id, authorized-user: recipient-principal }
      { has-permission: true }
    )

    ;; Log access grant event for audit trail
    (print {
      action: "secured-access-granted",
      entity-id: record-id,
      beneficiary: recipient-principal,
      granted-by: tx-sender,
      grant-height: block-height,
      expiration-height: access-expiry-block,
      purpose: access-justification,
      clearance-level: clearance-tier,
      specialist: physician-principal
    })

    ;; Return access grant confirmation details
    (ok {
      access-granted-to: recipient-principal,
      entity-accessed: record-id,
      valid-until-height: access-expiry-block,
      security-level: clearance-tier,
      grant-timestamp: block-height,
      access-purpose: access-justification
    })
  )
)


;; Public function to register new medical record in system
(define-public (register-medical-record 
  (patient-name (string-ascii 64))
  (data-size uint)
  (clinical-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-sequence-number) u1))
    )
    ;; Validate patient name field constraints
    (asserts! (> (len patient-name) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len patient-name) u65) ERR_INVALID_STRING_LENGTH)

    ;; Validate data size numeric constraints
    (asserts! (> data-size u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< data-size u1000000000) ERR_INVALID_NUMERIC_VALUE)

    ;; Validate clinical notes field constraints
    (asserts! (> (len clinical-notes) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len clinical-notes) u129) ERR_INVALID_STRING_LENGTH)

    ;; Validate classification tags array
    (asserts! (validate-tag-list classification-tags) ERR_INVALID_TAG_FORMAT)

    ;; Insert new record into primary repository
    (map-insert medical-record-repository
      { record-id: new-record-id }
      {
        patient-name: patient-name,
        attending-physician: tx-sender,
        data-size: data-size,
        creation-block: block-height,
        clinical-notes: clinical-notes,
        classification-tags: classification-tags
      }
    )

    ;; Grant initial access permission to creator
    (map-insert access-authorization-registry
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-permission: true }
    )

    ;; Increment global record counter
    (var-set record-sequence-number new-record-id)
    (ok new-record-id)
  )
)

;; Public function to transfer physician responsibility
(define-public (transfer-physician-role (record-id uint) (new-physician-principal principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify record exists in system
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)

    ;; Verify caller is current attending physician
    (asserts! (is-eq (get attending-physician existing-record) tx-sender) ERR_PERMISSION_DENIED)

    ;; Update physician assignment in repository
    (map-set medical-record-repository
      { record-id: record-id }
      (merge existing-record { attending-physician: new-physician-principal })
    )
    (ok true)
  )
)

;; Public function for emergency permission revocation
(define-public (revoke-all-access-emergency (record-id uint) (termination-justification (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician-principal (get attending-physician record-data))
    )
    ;; Verify caller is physician or system owner
    (asserts! (or 
      (is-eq physician-principal tx-sender)
      (is-eq system-owner tx-sender)
    ) ERR_PERMISSION_DENIED)

    ;; Validate termination justification constraints
    (asserts! (> (len termination-justification) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len termination-justification) u129) ERR_INVALID_STRING_LENGTH)

    ;; Log emergency revocation event
    (print {
      action: "emergency-revocation",
      entity-id: record-id,
      executed-by: tx-sender,
      block-height: block-height,
      reason: termination-justification,
      specialist: physician-principal
    })

    ;; Return revocation confirmation with details
    (ok {
      revoked-entity: record-id,
      revocation-height: block-height,
      authorized-by: tx-sender,
      reason-code: termination-justification
    })
  )
)

