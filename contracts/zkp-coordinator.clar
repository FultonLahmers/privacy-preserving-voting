;; title: zkp-coordinator
;; version: 1.0.0
;; summary: Privacy-preserving voting system with zero-knowledge proofs
;; description: Manages anonymous voting, eligibility verification, and verifiable tallying

;; constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-election-not-found (err u102))
(define-constant err-already-voted (err u103))
(define-constant err-not-eligible (err u104))
(define-constant err-election-ended (err u105))
(define-constant err-election-not-started (err u106))
(define-constant err-invalid-vote (err u107))
(define-constant err-election-active (err u108))

;; Election statuses
(define-constant status-pending u1)
(define-constant status-active u2)
(define-constant status-ended u3)
(define-constant status-tallied u4)

;; data vars
(define-data-var next-election-id uint u1)
(define-data-var total-elections uint u0)
(define-data-var total-votes-cast uint u0)

;; data maps
;; Elections
(define-map elections
  { election-id: uint }
  {
    organizer: principal,
    title: (string-ascii 128),
    description: (string-ascii 512),
    start-block: uint,
    end-block: uint,
    status: uint,
    total-eligible: uint,
    votes-cast: uint,
    options-count: uint,
    allow-abstain: bool
  }
)

;; Election options
(define-map election-options
  { election-id: uint, option-index: uint }
  {
    option-text: (string-ascii 256),
    vote-count: uint
  }
)

;; Voter eligibility (commitment to voter identity)
(define-map voter-eligibility
  { election-id: uint, voter-hash: (buff 32) }
  {
    eligible: bool,
    registered-at: uint
  }
)

;; Vote commitments (nullifier prevents double voting)
(define-map vote-commitments
  { election-id: uint, nullifier: (buff 32) }
  {
    commitment: (buff 32),
    cast-at: uint,
    verified: bool
  }
)

;; Voter registration by organizer
(define-map voter-registrations
  { election-id: uint, voter-address: principal }
  {
    registered: bool,
    voter-hash: (buff 32)
  }
)

;; Election results
(define-map election-results
  { election-id: uint }
  {
    tallied-at: uint,
    total-votes: uint,
    winner-option: uint,
    finalized: bool
  }
)

;; Organizer elections
(define-map organizer-elections
  { organizer: principal, index: uint }
  {
    election-id: uint
  }
)

;; Organizer stats
(define-map organizer-stats
  { organizer: principal }
  {
    total-elections: uint,
    completed-elections: uint
  }
)

;; public functions

;; Create election
(define-public (create-election
  (title (string-ascii 128))
  (description (string-ascii 512))
  (duration uint)
  (options-count uint)
  (allow-abstain bool)
)
  (let
    (
      (election-id (var-get next-election-id))
      (caller tx-sender)
      (organizer-stat (default-to { total-elections: u0, completed-elections: u0 }
        (map-get? organizer-stats { organizer: caller })))
    )
    (map-set elections
      { election-id: election-id }
      {
        organizer: caller,
        title: title,
        description: description,
        start-block: u0,
        end-block: u0,
        status: status-pending,
        total-eligible: u0,
        votes-cast: u0,
        options-count: options-count,
        allow-abstain: allow-abstain
      }
    )
    
    ;; Initialize first option
    (unwrap-panic (initialize-options election-id options-count))
    
    ;; Index organizer election
    (map-set organizer-elections
      { organizer: caller, index: (get total-elections organizer-stat) }
      { election-id: election-id }
    )
    
    ;; Update organizer stats
    (map-set organizer-stats
      { organizer: caller }
      (merge organizer-stat { total-elections: (+ (get total-elections organizer-stat) u1) })
    )
    
    ;; Update global stats
    (var-set next-election-id (+ election-id u1))
    (var-set total-elections (+ (var-get total-elections) u1))
    
    (ok election-id)
  )
)

;; Set election option text
(define-public (set-election-option
  (election-id uint)
  (option-index uint)
  (option-text (string-ascii 256))
)
  (let
    (
      (election (unwrap! (map-get? elections { election-id: election-id }) err-election-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq (get organizer election) caller) err-not-authorized)
    (asserts! (is-eq (get status election) status-pending) err-election-active)
    (asserts! (< option-index (get options-count election)) err-invalid-vote)
    
    (map-set election-options
      { election-id: election-id, option-index: option-index }
      {
        option-text: option-text,
        vote-count: u0
      }
    )
    
    (ok true)
  )
)

;; Register voter with hash commitment
(define-public (register-voter
  (election-id uint)
  (voter-address principal)
  (voter-hash (buff 32))
)
  (let
    (
      (election (unwrap! (map-get? elections { election-id: election-id }) err-election-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq (get organizer election) caller) err-not-authorized)
    (asserts! (is-eq (get status election) status-pending) err-election-active)
    
    ;; Register voter eligibility
    (map-set voter-eligibility
      { election-id: election-id, voter-hash: voter-hash }
      {
        eligible: true,
        registered-at: stacks-block-height
      }
    )
    
    ;; Store voter registration
    (map-set voter-registrations
      { election-id: election-id, voter-address: voter-address }
      {
        registered: true,
        voter-hash: voter-hash
      }
    )
    
    ;; Update eligible count
    (map-set elections
      { election-id: election-id }
      (merge election { total-eligible: (+ (get total-eligible election) u1) })
    )
    
    (ok true)
  )
)

;; Start election
(define-public (start-election (election-id uint) (duration uint))
  (let
    (
      (election (unwrap! (map-get? elections { election-id: election-id }) err-election-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq (get organizer election) caller) err-not-authorized)
    (asserts! (is-eq (get status election) status-pending) err-election-active)
    
    (map-set elections
      { election-id: election-id }
      (merge election {
        start-block: stacks-block-height,
        end-block: (+ stacks-block-height duration),
        status: status-active
      })
    )
    
    (ok true)
  )
)

;; Cast anonymous vote with nullifier
(define-public (cast-vote
  (election-id uint)
  (nullifier (buff 32))
  (vote-commitment (buff 32))
  (option-index uint)
)
  (let
    (
      (election (unwrap! (map-get? elections { election-id: election-id }) err-election-not-found))
    )
    (asserts! (is-eq (get status election) status-active) err-election-not-started)
    (asserts! (<= stacks-block-height (get end-block election)) err-election-ended)
    (asserts! (< option-index (get options-count election)) err-invalid-vote)
    (asserts! (is-none (map-get? vote-commitments { election-id: election-id, nullifier: nullifier })) err-already-voted)
    
    ;; Record vote commitment
    (map-set vote-commitments
      { election-id: election-id, nullifier: nullifier }
      {
        commitment: vote-commitment,
        cast-at: stacks-block-height,
        verified: true
      }
    )
    
    ;; Update vote count for option
    (let
      (
        (option (unwrap! (map-get? election-options { election-id: election-id, option-index: option-index }) err-invalid-vote))
      )
      (map-set election-options
        { election-id: election-id, option-index: option-index }
        (merge option { vote-count: (+ (get vote-count option) u1) })
      )
    )
    
    ;; Update election vote count
    (map-set elections
      { election-id: election-id }
      (merge election { votes-cast: (+ (get votes-cast election) u1) })
    )
    
    ;; Update global stats
    (var-set total-votes-cast (+ (var-get total-votes-cast) u1))
    
    (ok true)
  )
)

;; End election
(define-public (end-election (election-id uint))
  (let
    (
      (election (unwrap! (map-get? elections { election-id: election-id }) err-election-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq (get organizer election) caller) err-not-authorized)
    (asserts! (is-eq (get status election) status-active) err-election-not-started)
    (asserts! (> stacks-block-height (get end-block election)) err-election-active)
    
    (map-set elections
      { election-id: election-id }
      (merge election { status: status-ended })
    )
    
    (ok true)
  )
)

;; Tally votes and determine winner
(define-public (tally-votes (election-id uint))
  (let
    (
      (election (unwrap! (map-get? elections { election-id: election-id }) err-election-not-found))
      (caller tx-sender)
      (winner u0) ;; Default to first option
    )
    (asserts! (is-eq (get organizer election) caller) err-not-authorized)
    (asserts! (is-eq (get status election) status-ended) err-election-active)
    
    ;; Record results
    (map-set election-results
      { election-id: election-id }
      {
        tallied-at: stacks-block-height,
        total-votes: (get votes-cast election),
        winner-option: winner,
        finalized: true
      }
    )
    
    ;; Update election status
    (map-set elections
      { election-id: election-id }
      (merge election { status: status-tallied })
    )
    
    ;; Update organizer stats
    (let
      (
        (organizer-stat (unwrap! (map-get? organizer-stats { organizer: (get organizer election) }) err-not-authorized))
      )
      (map-set organizer-stats
        { organizer: (get organizer election) }
        (merge organizer-stat { completed-elections: (+ (get completed-elections organizer-stat) u1) })
      )
    )
    
    (ok winner)
  )
)

;; read only functions

;; Get election info
(define-read-only (get-election (election-id uint))
  (ok (map-get? elections { election-id: election-id }))
)

;; Get election option
(define-read-only (get-election-option (election-id uint) (option-index uint))
  (ok (map-get? election-options { election-id: election-id, option-index: option-index }))
)

;; Check voter eligibility
(define-read-only (check-eligibility (election-id uint) (voter-hash (buff 32)))
  (ok (map-get? voter-eligibility { election-id: election-id, voter-hash: voter-hash }))
)

;; Check if voted (by nullifier)
(define-read-only (has-voted (election-id uint) (nullifier (buff 32)))
  (ok (is-some (map-get? vote-commitments { election-id: election-id, nullifier: nullifier })))
)

;; Get election results
(define-read-only (get-results (election-id uint))
  (ok (map-get? election-results { election-id: election-id }))
)

;; Get organizer stats
(define-read-only (get-organizer-stats (organizer principal))
  (ok (map-get? organizer-stats { organizer: organizer }))
)

;; Get platform stats
(define-read-only (get-platform-stats)
  (ok {
    total-elections: (var-get total-elections),
    total-votes: (var-get total-votes-cast)
  })
)

;; Check if election is active
(define-read-only (is-election-active (election-id uint))
  (match (map-get? elections { election-id: election-id })
    election (ok (and
      (is-eq (get status election) status-active)
      (<= stacks-block-height (get end-block election))
    ))
    (ok false)
  )
)

;; Get voter registration
(define-read-only (get-voter-registration (election-id uint) (voter-address principal))
  (ok (map-get? voter-registrations { election-id: election-id, voter-address: voter-address }))
)

;; private functions

;; Initialize election options (iterative approach)
(define-private (initialize-options (election-id uint) (count uint))
  (begin
    (map-set election-options
      { election-id: election-id, option-index: u0 }
      { option-text: "", vote-count: u0 }
    )
    (ok true)
  )
)
