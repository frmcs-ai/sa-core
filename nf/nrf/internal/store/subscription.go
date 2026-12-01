// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// subscription.go — Postgres persistence for TS 29.510 §6.1.6.2.16
// SubscriptionData (NF-status subscriptions).
package store

import (
	"context"
	"time"

	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
)

// Subscription is the stored form of a SubscriptionData row.
type Subscription struct {
	ID              uuid.UUID
	NotificationURI string
	ReqNfType       string // empty ⇒ all NF types
	ValidityTime    *time.Time
}

// PutSubscription inserts a new subscription and returns its assigned
// id. The NRF assigns the id (the consumer doesn't choose it).
func (s *Postgres) PutSubscription(ctx context.Context, sub *Subscription) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	_, err := pool.Exec(ctx, `
		INSERT INTO nf_subscription (subscription_id, notification_uri, req_nf_type, validity_time)
		VALUES ($1, $2, NULLIF($3,''), $4)`,
		sub.ID, sub.NotificationURI, sub.ReqNfType, sub.ValidityTime)
	return err
}

// DeleteSubscription removes a subscription. Returns ErrNotFound if
// no row matched.
func (s *Postgres) DeleteSubscription(ctx context.Context, id uuid.UUID) error {
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	tag, err := pool.Exec(ctx, `DELETE FROM nf_subscription WHERE subscription_id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SubscribersFor returns every subscription that should be notified
// about an event on nfType: those scoped to that NF type plus the
// unscoped (all-types) subscriptions. Expired subscriptions are
// skipped.
func (s *Postgres) SubscribersFor(ctx context.Context, nfType string) ([]Subscription, error) {
	pool := s.pool.Pool()
	if pool == nil {
		return nil, ErrNotStarted
	}
	rows, err := pool.Query(ctx, `
		SELECT subscription_id, notification_uri, COALESCE(req_nf_type,''), validity_time
		FROM nf_subscription
		WHERE (req_nf_type IS NULL OR req_nf_type = $1)
		  AND (validity_time IS NULL OR validity_time > NOW())`, nfType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subscription
	for rows.Next() {
		var sub Subscription
		if err := rows.Scan(&sub.ID, &sub.NotificationURI, &sub.ReqNfType, &sub.ValidityTime); err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// SubscriptionToData renders a stored Subscription as the SBI
// SubscriptionData returned on create.
func SubscriptionToData(sub *Subscription) gen.SubscriptionData {
	d := gen.SubscriptionData{
		NfStatusNotificationUri: sub.NotificationURI,
	}
	id := sub.ID.String()
	d.SubscriptionId = &id
	if sub.ReqNfType != "" {
		t := gen.NFType(sub.ReqNfType)
		d.ReqNfType = &t
	}
	if sub.ValidityTime != nil {
		d.ValidityTime = sub.ValidityTime
	}
	return d
}
