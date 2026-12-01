// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"context"
	"errors"
)

// ErrNotFound is returned by Get when the SUPI has no AuthSubscription row.
var ErrNotFound = errors.New("store: subscription not found")

// ErrNotStarted is returned by operations before Start succeeds.
var ErrNotStarted = errors.New("store: backend not started")

// AuthMethod mirrors TS 29.505 §5.4.2.2 (AuthenticationSubscription)
// — the authenticationMethod attribute's AuthMethod enum.
type AuthMethod string

const (
	AuthMethod5GAKA       AuthMethod = "5G_AKA"
	AuthMethodEAPAKAPrime AuthMethod = "EAP_AKA_PRIME"
	AuthMethodEAPTLS      AuthMethod = "EAP_TLS"
)

// SequenceNumber mirrors TS 29.505 §5.4.2.23 SequenceNumber sub-object.
// All fields optional per the wire schema.
type SequenceNumber struct {
	// SqnScheme: GENERAL | NON_TIME_BASED | TIME_BASED per TS 33.102 §C.1.
	SqnScheme string
	// Sqn is a 48-bit value encoded as hex.
	Sqn string
	// LastIndexes maps an index name to its highest accepted value.
	LastIndexes map[string]int
	// IndLength is the IND field width (bits), 0..32.
	IndLength int
}

// AuthSubscription mirrors TS 29.505 §5.4.2.2 Table 5.4.2.2-1.
// Encrypted fields are stored verbatim; the UDR never decrypts them.
type AuthSubscription struct {
	// Supi is the row primary key.
	Supi string

	// AuthenticationMethod is required by the spec.
	AuthenticationMethod AuthMethod

	// EncPermanentKey is K (encrypted at rest) — TS 35.205 §5.
	EncPermanentKey string

	ProtectionParameterId string

	SequenceNumber SequenceNumber

	// AuthenticationManagementField is AMF (16-bit hex), TS 33.102 §6.3.2.
	AuthenticationManagementField string

	// AlgorithmId selects the Milenage variant, TS 35.205 / TS 35.206.
	AlgorithmId string

	// EncOpcKey is OPc (encrypted at rest), TS 35.205 §8.3.
	EncOpcKey  string
	EncTopcKey string

	VectorGenerationInHss bool
}

// Storage is the persistence contract the UDR HTTP handlers depend on.
// Implementations MUST be safe for concurrent use after Start.
// Snssai is an S-NSSAI (SST + optional SD hex), TS 29.571 §5.4.2.
type Snssai struct {
	Sst int
	Sd  string // 6-hex-digit slice descriptor, "" if absent
}

// AmData is the Access and Mobility Subscription Data the AMF reads at
// registration (TS 29.503 §6.1.6.2.4), narrowed to the attributes the
// AMF acts on: the subscribed UE-AMBR and the subscribed S-NSSAIs.
type AmData struct {
	// UE-AMBR as TS 29.571 BitRate strings (e.g. "1 Gbps"); "" unset.
	UeAmbrUplink   string
	UeAmbrDownlink string
	// DefaultSnssais is used when the UE requests no slice; Snssais is
	// the full subscribed set (TS 29.503 §6.1.6.2.11).
	DefaultSnssais []Snssai
	Snssais        []Snssai
}

// DnnInfo is one DNN available for an S-NSSAI plus whether it is the
// slice default (TS 29.503 §6.1.6.2.8 / TS 23.501 §5.6.1).
type DnnInfo struct {
	Dnn     string
	Default bool
}

// SmfSelData is the SMF Selection Subscription Data the SMF reads at
// PDU Session Establishment (TS 29.503 §6.1.6.2.6): per-S-NSSAI DNN
// configurations, keyed by the S-NSSAI string ("sst" or "sst-sd").
type SmfSelData struct {
	SnssaiInfos map[string][]DnnInfo
}

type Storage interface {
	// Get returns the AuthSubscription for the given SUPI.
	// Returns ErrNotFound if absent.
	Get(ctx context.Context, supi string) (AuthSubscription, error)

	// Put inserts or replaces the AuthSubscription row.
	Put(ctx context.Context, sub AuthSubscription) error

	// GetAmData returns the Access and Mobility Subscription Data for
	// the SUPI. Returns ErrNotFound if not provisioned.
	GetAmData(ctx context.Context, supi string) (AmData, error)

	// PutAmData upserts the Access and Mobility Subscription Data.
	PutAmData(ctx context.Context, supi string, d AmData) error

	// GetSmfSelData returns the SMF Selection Subscription Data for the
	// SUPI. Returns ErrNotFound if not provisioned.
	GetSmfSelData(ctx context.Context, supi string) (SmfSelData, error)

	// PutSmfSelData upserts the SMF Selection Subscription Data.
	PutSmfSelData(ctx context.Context, supi string, d SmfSelData) error

	// GetSmData returns the Session Management Subscription Data for the
	// SUPI as opaque JSON (an array of SessionManagementSubscriptionData).
	// Returns ErrNotFound if not provisioned.
	GetSmData(ctx context.Context, supi string) ([]byte, error)

	// PutSmData upserts the Session Management Subscription Data (opaque
	// JSON array).
	PutSmData(ctx context.Context, supi string, raw []byte) error

	// GetSmPolicyData returns the SM Policy Data (TS 29.519 §5.4.2.5)
	// for the SUPI as opaque JSON. Returns ErrNotFound if not
	// provisioned.
	GetSmPolicyData(ctx context.Context, supi string) ([]byte, error)

	// PutSmPolicyData upserts the SM Policy Data (opaque JSON object).
	PutSmPolicyData(ctx context.Context, supi string, raw []byte) error

	// GetAmfContext returns the stored AMF (3GPP access) registration
	// context for the SUPI as opaque JSON. Returns ErrNotFound if no
	// AMF currently serves the UE. This is UE context data (read-write),
	// not provisioned subscription data.
	GetAmfContext(ctx context.Context, supi string) ([]byte, error)

	// PutAmfContext upserts the AMF registration context (opaque JSON).
	PutAmfContext(ctx context.Context, supi string, raw []byte) error

	// DeleteAmfContext removes the AMF registration context. Idempotent
	// — deleting an absent context is not an error.
	DeleteAmfContext(ctx context.Context, supi string) error

	// UpdateSequenceNumber sets the persisted SQN floor for the SUPI.
	// Called by the UDM's SQN-flusher path via PATCH /auth-subscription.
	// Returns ErrNotFound if the SUPI row doesn't exist (no implicit
	// create).
	UpdateSequenceNumber(ctx context.Context, supi string, sn SequenceNumber) error

	// Delete removes the row. Returns ErrNotFound on missing SUPI.
	Delete(ctx context.Context, supi string) error

	// ListSubscribers returns a compact read-only summary of every
	// provisioned subscriber. This is an OAM/observability surface (the
	// core-console Subscribers view), NOT a 3GPP Nudr operation, and it
	// never returns key material.
	ListSubscribers(ctx context.Context) ([]SubscriberSummary, error)

	// ListPolicies returns a compact read-only summary of every SM Policy
	// Data document (TS 29.519 §5.4.2.5) currently provisioned: the per
	// slice/DNN PCC rules the PCF hands the SMF. OAM/observability surface
	// (the core-console Policy view), NOT a 3GPP Nudr operation.
	ListPolicies(ctx context.Context) ([]PolicySummary, error)
}

// UEPolicyStorage is the TS 29.519 clause 5.2.4 UE Policy Set persistence
// surface. It is separate from Storage so non-policy test stores do not have
// to pretend they implement a standards resource they cannot preserve.
type UEPolicyStorage interface {
	GetUePolicySet(ctx context.Context, supi string) ([]byte, error)
	PutUePolicySet(ctx context.Context, supi string, raw []byte) error
}

// SubscriberSummary is a compact, read-only view of a provisioned subscriber
// for OAM/observability. It joins what a UE has provisioned across the auth /
// AM / SM / policy tables; it deliberately exposes no key material.
type SubscriberSummary struct {
	Supi       string   `json:"supi"`
	AuthMethod string   `json:"authMethod"`
	Slices     []string `json:"slices"`
	AmbrUl     string   `json:"ambrUl"`
	AmbrDl     string   `json:"ambrDl"`
	Dnns       []string `json:"dnns"`
	HasPolicy  bool     `json:"hasPolicy"`
}

// PolicySummary is a compact, read-only view of one subscriber's SM Policy
// Data (TS 29.519): the SUPI plus the flattened per slice/DNN PCC rules.
type PolicySummary struct {
	Supi  string       `json:"supi"`
	Rules []PolicyRule `json:"rules"`
}

// PolicyRule is one slice+DNN policy entry inside an SM Policy Data document
// (smPolicySnssaiData[snssai].smPolicyDnnData[dnn]).
type PolicyRule struct {
	Snssai   string   `json:"snssai"`
	Dnn      string   `json:"dnn"`
	GbrUl    string   `json:"gbrUl,omitempty"`
	GbrDl    string   `json:"gbrDl,omitempty"`
	Online   bool     `json:"online"`
	Offline  bool     `json:"offline"`
	Services []string `json:"services,omitempty"`
}
