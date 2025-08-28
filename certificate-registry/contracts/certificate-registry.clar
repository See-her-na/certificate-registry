;; ============================================================================
;; DIGITAL CERTIFICATE REGISTRY SMART CONTRACT
;; ============================================================================
;; A comprehensive certificate issuance and verification system with advanced
;; administrative controls, state tracking, and security features.

;; ============================================================================
;; ERROR CONSTANTS
;; ============================================================================

(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-certificate-not-found (err u102))
(define-constant err-certificate-already-exists (err u103))
(define-constant err-invalid-recipient (err u104))
(define-constant err-invalid-certificate-type (err u105))
(define-constant err-contract-paused (err u106))
(define-constant err-issuer-not-registered (err u107))
(define-constant err-issuer-suspended (err u108))
(define-constant err-certificate-revoked (err u109))
(define-constant err-invalid-expiry-date (err u110))
(define-constant err-certificate-expired (err u111))
(define-constant err-batch-size-exceeded (err u112))
(define-constant err-invalid-metadata (err u113))
(define-constant err-duplicate-serial-number (err u114))

;; ============================================================================
;; DATA CONSTANTS
;; ============================================================================

(define-constant contract-owner tx-sender)
(define-constant max-batch-size u50)
(define-constant max-metadata-length u500)
(define-constant max-certificate-type-length u100)
(define-constant max-recipient-name-length u200)

;; ============================================================================
;; DATA VARIABLES
;; ============================================================================

(define-data-var contract-paused bool false)
(define-data-var certificate-counter uint u0)
(define-data-var total-certificates-issued uint u0)
(define-data-var total-certificates-revoked uint u0)
(define-data-var total-registered-issuers uint u0)
(define-data-var registration-fee uint u1000000) ;; 1 STX in microSTX
(define-data-var verification-fee uint u100000)  ;; 0.1 STX in microSTX

;; ============================================================================
;; DATA MAPS
;; ============================================================================

;; Core certificate storage
(define-map certificates
  uint
  {
    certificate-id: uint,
    recipient-name: (string-ascii 200),
    recipient-address: (optional principal),
    certificate-type: (string-ascii 100),
    issuer: principal,
    issue-date: uint,
    expiry-date: (optional uint),
    metadata: (string-ascii 500),
    serial-number: (string-ascii 50),
    is-revoked: bool,
    revocation-reason: (optional (string-ascii 200)),
    revocation-date: (optional uint)
  }
)

;; Issuer registration and management
(define-map registered-issuers
  principal
  {
    issuer-name: (string-ascii 100),
    registration-date: uint,
    is-active: bool,
    certificates-issued: uint,
    reputation-score: uint,
    contact-info: (string-ascii 200),
    verification-level: (string-ascii 20) ;; "basic", "verified", "premium"
  }
)

;; Certificate type definitions and validation
(define-map certificate-types
  (string-ascii 100)
  {
    type-name: (string-ascii 100),
    description: (string-ascii 300),
    is-active: bool,
    required-verification-level: (string-ascii 20),
    created-by: principal,
    creation-date: uint
  }
)

;; Serial number tracking for uniqueness
(define-map serial-numbers
  (string-ascii 50)
  {
    certificate-id: uint,
    issuer: principal,
    issue-date: uint
  }
)

;; Event logging for audit trail
(define-map event-logs
  uint
  {
    event-id: uint,
    event-type: (string-ascii 50),
    certificate-id: (optional uint),
    actor: principal,
    timestamp: uint,
    details: (string-ascii 300)
  }
)

;; Administrative permissions
(define-map admin-permissions
  principal
  {
    can-manage-issuers: bool,
    can-manage-types: bool,
    can-revoke-certificates: bool,
    can-pause-contract: bool,
    granted-by: principal,
    granted-date: uint
  }
)

;; ============================================================================
;; PRIVATE HELPER FUNCTIONS
;; ============================================================================

(define-private (is-contract-owner (user principal))
  (is-eq user contract-owner)
)

(define-private (has-admin-permission (user principal) (permission (string-ascii 20)))
  (or 
    (is-contract-owner user)
    (match (map-get? admin-permissions user)
      admin-data
      (cond
        ((is-eq permission "manage-issuers") (get can-manage-issuers admin-data))
        ((is-eq permission "manage-types") (get can-manage-types admin-data))
        ((is-eq permission "revoke") (get can-revoke-certificates admin-data))
        ((is-eq permission "pause") (get can-pause-contract admin-data))
        false
      )
      false
    )
  )
)

(define-private (is-issuer-authorized (issuer principal))
  (match (map-get? registered-issuers issuer)
    issuer-data (get is-active issuer-data)
    false
  )
)

(define-private (validate-certificate-type (cert-type (string-ascii 100)))
  (match (map-get? certificate-types cert-type)
    type-data (get is-active type-data)
    false
  )
)

(define-private (log-event (event-type (string-ascii 50)) (cert-id (optional uint)) (details (string-ascii 300)))
  (let
    (
      (event-id (+ (var-get certificate-counter) u1))
    )
    (map-set event-logs event-id
      {
        event-id: event-id,
        event-type: event-type,
        certificate-id: cert-id,
        actor: tx-sender,
        timestamp: block-height,
        details: details
      }
    )
    (ok event-id)
  )
)

(define-private (increment-counter)
  (let
    (
      (current-counter (var-get certificate-counter))
      (new-counter (+ current-counter u1))
    )
    (var-set certificate-counter new-counter)
    new-counter
  )
)

;; ============================================================================
;; CORE CERTIFICATE FUNCTIONS
;; ============================================================================

(define-public (issue-certificate 
  (recipient-name (string-ascii 200))
  (recipient-address (optional principal))
  (certificate-type (string-ascii 100))
  (expiry-date (optional uint))
  (metadata (string-ascii 500))
  (serial-number (string-ascii 50))
)
  (let
    (
      (certificate-id (increment-counter))
    )
    (asserts! (not (var-get contract-paused)) err-contract-paused)
    (asserts! (is-issuer-authorized tx-sender) err-issuer-not-registered)
    (asserts! (validate-certificate-type certificate-type) err-invalid-certificate-type)
    (asserts! (> (len recipient-name) u0) err-invalid-recipient)
    (asserts! (<= (len metadata) max-metadata-length) err-invalid-metadata)
    (asserts! (is-none (map-get? serial-numbers serial-number)) err-duplicate-serial-number)
    
    ;; Validate expiry date if provided
    (match expiry-date
      expiry (asserts! (> expiry block-height) err-invalid-expiry-date)
      true
    )
    
    ;; Store certificate
    (map-set certificates certificate-id
      {
        certificate-id: certificate-id,
        recipient-name: recipient-name,
        recipient-address: recipient-address,
        certificate-type: certificate-type,
        issuer: tx-sender,
        issue-date: block-height,
        expiry-date: expiry-date,
        metadata: metadata,
        serial-number: serial-number,
        is-revoked: false,
        revocation-reason: none,
        revocation-date: none
      }
    )
    
    ;; Store serial number
    (map-set serial-numbers serial-number
      {
        certificate-id: certificate-id,
        issuer: tx-sender,
        issue-date: block-height
      }
    )
    
    ;; Update issuer statistics
    (match (map-get? registered-issuers tx-sender)
      issuer-data
      (map-set registered-issuers tx-sender
        (merge issuer-data { certificates-issued: (+ (get certificates-issued issuer-data) u1) })
      )
      false
    )
    
    ;; Update global counters
    (var-set total-certificates-issued (+ (var-get total-certificates-issued) u1))
    
    ;; Log event
    (try! (log-event "certificate-issued" (some certificate-id) 
           (concat "Certificate issued to " recipient-name)))
    
    (ok certificate-id)
  )
)

(define-public (revoke-certificate (certificate-id uint) (reason (string-ascii 200)))
  (let
    (
      (certificate (unwrap! (map-get? certificates certificate-id) err-certificate-not-found))
    )
    (asserts! (not (var-get contract-paused)) err-contract-paused)
    (asserts! 
      (or 
        (is-eq tx-sender (get issuer certificate))
        (has-admin-permission tx-sender "revoke")
      ) 
      err-not-authorized
    )
    (asserts! (not (get is-revoked certificate)) err-certificate-revoked)
    
    ;; Update certificate with revocation info
    (map-set certificates certificate-id
      (merge certificate
        {
          is-revoked: true,
          revocation-reason: (some reason),
          revocation-date: (some block-height)
        }
      )
    )
    
    ;; Update global counter
    (var-set total-certificates-revoked (+ (var-get total-certificates-revoked) u1))
    
    ;; Log event
    (try! (log-event "certificate-revoked" (some certificate-id) reason))
    
    (ok true)
  )
)

(define-public (verify-certificate (certificate-id uint))
  (let
    (
      (certificate (unwrap! (map-get? certificates certificate-id) err-certificate-not-found))
    )
    (asserts! (not (get is-revoked certificate)) err-certificate-revoked)
    
    ;; Check expiry if set
    (match (get expiry-date certificate)
      expiry (asserts! (< block-height expiry) err-certificate-expired)
      true
    )
    
    ;; Log verification event
    (try! (log-event "certificate-verified" (some certificate-id) "Certificate verification successful"))
    
    (ok certificate)
  )
)

(define-public (batch-issue-certificates (certificates-data (list 50 {
  recipient-name: (string-ascii 200),
  recipient-address: (optional principal),
  certificate-type: (string-ascii 100),
  expiry-date: (optional uint),
  metadata: (string-ascii 500),
  serial-number: (string-ascii 50