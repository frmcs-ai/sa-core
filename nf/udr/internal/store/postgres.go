// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/makemytechnology/mmt-studio-core/platform/db"
)

// Postgres is the production Storage backed by a *db.Pool.
//
// It is a thin wrapper — the Pool holds the connection lifecycle;
// this type just owns SQL. So this struct has no Start/Stop of its
// own: lifecycle.Manager registers *db.Pool, which is enough.
type Postgres struct {
	pool *db.Pool
}

// NewPostgres constructs a Postgres-backed Storage on top of an
// existing *db.Pool. The pool MUST be Started before Get/Put are
// called.
func NewPostgres(pool *db.Pool) *Postgres {
	return &Postgres{pool: pool}
}

// Get implements Storage.
func (s *Postgres) Get(ctx context.Context, supi string) (AuthSubscription, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return AuthSubscription{}, ErrNotStarted
	}
	const q = `
SELECT supi,
       authentication_method,
       COALESCE(enc_permanent_key, ''),
       COALESCE(protection_parameter_id, ''),
       COALESCE(sqn_scheme, ''),
       COALESCE(sqn, ''),
       COALESCE(sqn_ind_length, 0),
       sqn_last_indexes,
       COALESCE(authentication_management_field, ''),
       COALESCE(algorithm_id, ''),
       COALESCE(enc_opc_key, ''),
       COALESCE(enc_topc_key, ''),
       COALESCE(vector_generation_in_hss, FALSE)
FROM auth_subscription
WHERE supi = $1`
	var sub AuthSubscription
	var rawIndexes []byte
	err := pool.QueryRow(ctx, q, supi).Scan(
		&sub.Supi,
		&sub.AuthenticationMethod,
		&sub.EncPermanentKey,
		&sub.ProtectionParameterId,
		&sub.SequenceNumber.SqnScheme,
		&sub.SequenceNumber.Sqn,
		&sub.SequenceNumber.IndLength,
		&rawIndexes,
		&sub.AuthenticationManagementField,
		&sub.AlgorithmId,
		&sub.EncOpcKey,
		&sub.EncTopcKey,
		&sub.VectorGenerationInHss,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthSubscription{}, ErrNotFound
	}
	if err != nil {
		return AuthSubscription{}, fmt.Errorf("udr: get %s: %w", supi, err)
	}
	if len(rawIndexes) > 0 {
		if err := json.Unmarshal(rawIndexes, &sub.SequenceNumber.LastIndexes); err != nil {
			return AuthSubscription{}, fmt.Errorf("udr: decode lastIndexes for %s: %w", supi, err)
		}
	}
	return sub, nil
}

// Put implements Storage. Upserts the row; sqn_last_indexes is stored
// as JSONB (NULL when empty) so PATCH ops can later target it.
func (s *Postgres) Put(ctx context.Context, sub AuthSubscription) error {
	if sub.Supi == "" {
		return errors.New("udr: SUPI is empty")
	}
	if sub.AuthenticationMethod == "" {
		return errors.New("udr: AuthenticationMethod is required")
	}
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	var indexesJSON []byte
	if len(sub.SequenceNumber.LastIndexes) > 0 {
		var err error
		indexesJSON, err = json.Marshal(sub.SequenceNumber.LastIndexes)
		if err != nil {
			return fmt.Errorf("udr: encode lastIndexes: %w", err)
		}
	}
	const q = `
INSERT INTO auth_subscription (
    supi, authentication_method, enc_permanent_key,
    protection_parameter_id,
    sqn_scheme, sqn, sqn_ind_length, sqn_last_indexes,
    authentication_management_field, algorithm_id,
    enc_opc_key, enc_topc_key, vector_generation_in_hss
) VALUES (
    $1, $2, NULLIF($3, ''),
    NULLIF($4, ''),
    NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, 0), $8,
    NULLIF($9, ''), NULLIF($10, ''),
    NULLIF($11, ''), NULLIF($12, ''), $13
)
ON CONFLICT (supi) DO UPDATE SET
    authentication_method           = EXCLUDED.authentication_method,
    enc_permanent_key               = EXCLUDED.enc_permanent_key,
    protection_parameter_id         = EXCLUDED.protection_parameter_id,
    sqn_scheme                      = EXCLUDED.sqn_scheme,
    sqn                             = EXCLUDED.sqn,
    sqn_ind_length                  = EXCLUDED.sqn_ind_length,
    sqn_last_indexes                = EXCLUDED.sqn_last_indexes,
    authentication_management_field = EXCLUDED.authentication_management_field,
    algorithm_id                    = EXCLUDED.algorithm_id,
    enc_opc_key                     = EXCLUDED.enc_opc_key,
    enc_topc_key                    = EXCLUDED.enc_topc_key,
    vector_generation_in_hss        = EXCLUDED.vector_generation_in_hss`
	_, err := pool.Exec(ctx, q,
		sub.Supi,
		string(sub.AuthenticationMethod),
		sub.EncPermanentKey,
		sub.ProtectionParameterId,
		sub.SequenceNumber.SqnScheme,
		sub.SequenceNumber.Sqn,
		sub.SequenceNumber.IndLength,
		indexesJSON,
		sub.AuthenticationManagementField,
		sub.AlgorithmId,
		sub.EncOpcKey,
		sub.EncTopcKey,
		sub.VectorGenerationInHss,
	)
	if err != nil {
		return fmt.Errorf("udr: put %s: %w", sub.Supi, err)
	}
	return nil
}

// UpdateSequenceNumber implements Storage. Returns ErrNotFound if no
// row exists for supi — UDM-initiated SQN flushes never create a
// subscription out of thin air.
func (s *Postgres) UpdateSequenceNumber(ctx context.Context, supi string, sn SequenceNumber) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	var indexesJSON []byte
	if len(sn.LastIndexes) > 0 {
		var err error
		indexesJSON, err = json.Marshal(sn.LastIndexes)
		if err != nil {
			return fmt.Errorf("udr: encode lastIndexes: %w", err)
		}
	}
	const q = `
UPDATE auth_subscription
SET sqn_scheme       = NULLIF($2, ''),
    sqn              = NULLIF($3, ''),
    sqn_ind_length   = NULLIF($4, 0),
    sqn_last_indexes = $5
WHERE supi = $1`
	tag, err := pool.Exec(ctx, q, supi, sn.SqnScheme, sn.Sqn, sn.IndLength, indexesJSON)
	if err != nil {
		return fmt.Errorf("udr: update SQN for %s: %w", supi, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// GetAmData implements Storage. The AM subscription data is stored as
// a JSONB document keyed by SUPI (a provisioned reference record, not
// live state) in the am_subscription table.
func (s *Postgres) GetAmData(ctx context.Context, supi string) (AmData, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return AmData{}, ErrNotStarted
	}
	var raw []byte
	err := pool.QueryRow(ctx, `SELECT data FROM am_subscription WHERE supi = $1`, supi).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return AmData{}, ErrNotFound
	}
	if err != nil {
		return AmData{}, fmt.Errorf("udr: get am-data %s: %w", supi, err)
	}
	var d AmData
	if err := json.Unmarshal(raw, &d); err != nil {
		return AmData{}, fmt.Errorf("udr: decode am-data %s: %w", supi, err)
	}
	return d, nil
}

// PutAmData implements Storage — idempotent upsert of the JSONB doc.
func (s *Postgres) PutAmData(ctx context.Context, supi string, d AmData) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("udr: encode am-data %s: %w", supi, err)
	}
	_, err = pool.Exec(ctx,
		`INSERT INTO am_subscription (supi, data) VALUES ($1, $2)
		 ON CONFLICT (supi) DO UPDATE SET data = EXCLUDED.data`, supi, raw)
	if err != nil {
		return fmt.Errorf("udr: put am-data %s: %w", supi, err)
	}
	return nil
}

// GetSmfSelData implements Storage — a JSONB doc keyed by SUPI in the
// smf_sel_subscription table.
func (s *Postgres) GetSmfSelData(ctx context.Context, supi string) (SmfSelData, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return SmfSelData{}, ErrNotStarted
	}
	var raw []byte
	err := pool.QueryRow(ctx, `SELECT data FROM smf_sel_subscription WHERE supi = $1`, supi).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return SmfSelData{}, ErrNotFound
	}
	if err != nil {
		return SmfSelData{}, fmt.Errorf("udr: get smf-sel %s: %w", supi, err)
	}
	var d SmfSelData
	if err := json.Unmarshal(raw, &d); err != nil {
		return SmfSelData{}, fmt.Errorf("udr: decode smf-sel %s: %w", supi, err)
	}
	return d, nil
}

// PutSmfSelData implements Storage — idempotent upsert of the JSONB doc.
func (s *Postgres) PutSmfSelData(ctx context.Context, supi string, d SmfSelData) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("udr: encode smf-sel %s: %w", supi, err)
	}
	_, err = pool.Exec(ctx,
		`INSERT INTO smf_sel_subscription (supi, data) VALUES ($1, $2)
		 ON CONFLICT (supi) DO UPDATE SET data = EXCLUDED.data`, supi, raw)
	if err != nil {
		return fmt.Errorf("udr: put smf-sel %s: %w", supi, err)
	}
	return nil
}

// GetSmData implements Storage — SM subscription data is stored as an
// opaque JSONB doc (the SessionManagementSubscriptionData array) keyed
// by SUPI in the sm_subscription table.
func (s *Postgres) GetSmData(ctx context.Context, supi string) ([]byte, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	var raw []byte
	err := pool.QueryRow(ctx, `SELECT data FROM sm_subscription WHERE supi = $1`, supi).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("udr: get sm-data %s: %w", supi, err)
	}
	return raw, nil
}

// PutSmData implements Storage — idempotent upsert of the opaque JSON.
func (s *Postgres) PutSmData(ctx context.Context, supi string, raw []byte) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	_, err := pool.Exec(ctx,
		`INSERT INTO sm_subscription (supi, data) VALUES ($1, $2)
		 ON CONFLICT (supi) DO UPDATE SET data = EXCLUDED.data`, supi, raw)
	if err != nil {
		return fmt.Errorf("udr: put sm-data %s: %w", supi, err)
	}
	return nil
}

// GetSmPolicyData implements Storage — SM policy data (TS 29.519
// §5.4.2.5) is stored as an opaque JSONB doc keyed by SUPI in the
// sm_policy_data table.
func (s *Postgres) GetSmPolicyData(ctx context.Context, supi string) ([]byte, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	var raw []byte
	err := pool.QueryRow(ctx, `SELECT data FROM sm_policy_data WHERE supi = $1`, supi).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("udr: get sm-policy-data %s: %w", supi, err)
	}
	return raw, nil
}

// PutSmPolicyData implements Storage — idempotent upsert of the opaque
// SmPolicyData JSON.
func (s *Postgres) PutSmPolicyData(ctx context.Context, supi string, raw []byte) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	_, err := pool.Exec(ctx,
		`INSERT INTO sm_policy_data (supi, data) VALUES ($1, $2)
		 ON CONFLICT (supi) DO UPDATE SET data = EXCLUDED.data`, supi, raw)
	if err != nil {
		return fmt.Errorf("udr: put sm-policy-data %s: %w", supi, err)
	}
	return nil
}

// GetUePolicySet reads the TS 29.519 clause 5.2.4 UE Policy Set as the
// standards-defined opaque JSON object provisioned for the subscriber.
func (s *Postgres) GetUePolicySet(ctx context.Context, supi string) ([]byte, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	var raw []byte
	err := pool.QueryRow(ctx, `SELECT data FROM ue_policy_set WHERE supi = $1`, supi).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("udr: get ue-policy-set %s: %w", supi, err)
	}
	return raw, nil
}

// PutUePolicySet idempotently stores one TS 29.519 UePolicySet JSON object.
func (s *Postgres) PutUePolicySet(ctx context.Context, supi string, raw []byte) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	_, err := pool.Exec(ctx,
		`INSERT INTO ue_policy_set (supi, data) VALUES ($1, $2)
		 ON CONFLICT (supi) DO UPDATE SET data = EXCLUDED.data`, supi, raw)
	if err != nil {
		return fmt.Errorf("udr: put ue-policy-set %s: %w", supi, err)
	}
	return nil
}

// GetAmfContext implements Storage — the AMF registration context is
// stored as an opaque JSONB doc keyed by SUPI in the amf_context table.
func (s *Postgres) GetAmfContext(ctx context.Context, supi string) ([]byte, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	var raw []byte
	err := pool.QueryRow(ctx, `SELECT data FROM amf_context WHERE supi = $1`, supi).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("udr: get amf-context %s: %w", supi, err)
	}
	return raw, nil
}

// PutAmfContext implements Storage — idempotent upsert of the opaque
// JSON doc.
func (s *Postgres) PutAmfContext(ctx context.Context, supi string, raw []byte) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	_, err := pool.Exec(ctx,
		`INSERT INTO amf_context (supi, data) VALUES ($1, $2)
		 ON CONFLICT (supi) DO UPDATE SET data = EXCLUDED.data`, supi, raw)
	if err != nil {
		return fmt.Errorf("udr: put amf-context %s: %w", supi, err)
	}
	return nil
}

// DeleteAmfContext implements Storage — idempotent (no ErrNotFound).
func (s *Postgres) DeleteAmfContext(ctx context.Context, supi string) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	if _, err := pool.Exec(ctx, `DELETE FROM amf_context WHERE supi = $1`, supi); err != nil {
		return fmt.Errorf("udr: delete amf-context %s: %w", supi, err)
	}
	return nil
}

// Delete implements Storage.
func (s *Postgres) Delete(ctx context.Context, supi string) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	tag, err := pool.Exec(ctx, `DELETE FROM auth_subscription WHERE supi = $1`, supi)
	if err != nil {
		return fmt.Errorf("udr: delete %s: %w", supi, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ListSubscribers implements Storage — a read-only OAM/observability join over
// auth + AM + SM + policy so the console can show who is provisioned and with
// what. Never returns key material (only the auth method label).
func (s *Postgres) ListSubscribers(ctx context.Context) ([]SubscriberSummary, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	const q = `
SELECT a.supi, a.authentication_method,
       COALESCE(am.data::text, ''), COALESCE(sm.data::text, ''),
       (sp.supi IS NOT NULL)
FROM auth_subscription a
LEFT JOIN am_subscription am ON am.supi = a.supi
LEFT JOIN sm_subscription sm ON sm.supi = a.supi
LEFT JOIN sm_policy_data  sp ON sp.supi = a.supi
ORDER BY a.supi
LIMIT 2000`
	rows, err := pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("udr: list subscribers: %w", err)
	}
	defer rows.Close()
	out := make([]SubscriberSummary, 0, 64)
	for rows.Next() {
		var supi, method, amRaw, smRaw string
		var hasPolicy bool
		if err := rows.Scan(&supi, &method, &amRaw, &smRaw, &hasPolicy); err != nil {
			return nil, err
		}
		sub := SubscriberSummary{Supi: supi, AuthMethod: method, HasPolicy: hasPolicy}
		summariseAmData(amRaw, &sub)
		summariseSmData(smRaw, &sub)
		out = append(out, sub)
	}
	return out, rows.Err()
}

// summariseAmData pulls the default S-NSSAIs + subscribed UE-AMBR out of the
// AM subscription JSON (best-effort; unknown shapes are skipped).
func summariseAmData(raw string, sub *SubscriberSummary) {
	if raw == "" {
		return
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return
	}
	if ambr, ok := m["subscribedUeAmbr"].(map[string]any); ok {
		sub.AmbrUl, _ = ambr["uplink"].(string)
		sub.AmbrDl, _ = ambr["downlink"].(string)
	}
	if nssai, ok := m["nssai"].(map[string]any); ok {
		if def, ok := nssai["defaultSingleNssais"].([]any); ok {
			for _, s := range def {
				if sn, ok := s.(map[string]any); ok {
					sub.Slices = append(sub.Slices, snssaiLabel(sn))
				}
			}
		}
	}
}

// summariseSmData pulls the configured DNN names out of the SM subscription
// JSON (an array of SessionManagementSubscriptionData).
func summariseSmData(raw string, sub *SubscriberSummary) {
	if raw == "" {
		return
	}
	var arr []map[string]any
	if json.Unmarshal([]byte(raw), &arr) != nil {
		return
	}
	seen := map[string]bool{}
	for _, e := range arr {
		if dc, ok := e["dnnConfigurations"].(map[string]any); ok {
			for dnn := range dc {
				if !seen[dnn] {
					seen[dnn] = true
					sub.Dnns = append(sub.Dnns, dnn)
				}
			}
		}
	}
}

func snssaiLabel(m map[string]any) string {
	sst := 0
	if v, ok := m["sst"].(float64); ok {
		sst = int(v)
	}
	if sd, _ := m["sd"].(string); sd != "" {
		return fmt.Sprintf("%d/%s", sst, sd)
	}
	return fmt.Sprintf("%d", sst)
}

// ListPolicies implements Storage — a read-only OAM/observability view of
// every SM Policy Data document, flattened to per slice/DNN PCC rules.
func (s *Postgres) ListPolicies(ctx context.Context) ([]PolicySummary, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	rows, err := pool.Query(ctx, `SELECT supi, data::text FROM sm_policy_data ORDER BY supi LIMIT 2000`)
	if err != nil {
		return nil, fmt.Errorf("udr: list policies: %w", err)
	}
	defer rows.Close()
	out := make([]PolicySummary, 0, 64)
	for rows.Next() {
		var supi, raw string
		if err := rows.Scan(&supi, &raw); err != nil {
			return nil, err
		}
		out = append(out, PolicySummary{Supi: supi, Rules: parsePolicyRules(raw)})
	}
	return out, rows.Err()
}

// parsePolicyRules flattens an SM Policy Data document (TS 29.519) into the
// per slice/DNN rule list the console renders (best-effort; unknown shapes
// yield no rules rather than an error).
func parsePolicyRules(raw string) []PolicyRule {
	var doc struct {
		SmPolicySnssaiData map[string]struct {
			Snssai          map[string]any `json:"snssai"`
			SmPolicyDnnData map[string]struct {
				Dnn             string   `json:"dnn"`
				GbrUl           string   `json:"gbrUl"`
				GbrDl           string   `json:"gbrDl"`
				Online          bool     `json:"online"`
				Offline         bool     `json:"offline"`
				AllowedServices []string `json:"allowedServices"`
			} `json:"smPolicyDnnData"`
		} `json:"smPolicySnssaiData"`
	}
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return nil
	}
	var rules []PolicyRule
	for _, sl := range doc.SmPolicySnssaiData {
		label := snssaiLabel(sl.Snssai)
		for dnn, d := range sl.SmPolicyDnnData {
			name := d.Dnn
			if name == "" {
				name = dnn
			}
			rules = append(rules, PolicyRule{
				Snssai:   label,
				Dnn:      name,
				GbrUl:    d.GbrUl,
				GbrDl:    d.GbrDl,
				Online:   d.Online,
				Offline:  d.Offline,
				Services: d.AllowedServices,
			})
		}
	}
	return rules
}
