// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package store

import (
	"context"
	"fmt"
)

// ProvisioningDeleter implements the local OAM lifecycle contract in
// docs/testing/subscriber-fixture-lifecycle.md; it is not a Nudr operation.
type ProvisioningDeleter interface {
	DeleteProvisionedData(context.Context, string, string) error
}

// DeleteProvisionedData removes exactly one named dataset, idempotently.
func (s *Postgres) DeleteProvisionedData(ctx context.Context, supi, dataset string) error {
	queries := map[string]string{
		"authentication-subscription":     "DELETE FROM auth_subscription WHERE supi = $1",
		"am-data":                         "DELETE FROM am_subscription WHERE supi = $1",
		"smf-selection-subscription-data": "DELETE FROM smf_sel_subscription WHERE supi = $1",
		"sm-data":                         "DELETE FROM sm_subscription WHERE supi = $1",
	}
	query, ok := queries[dataset]
	if !ok {
		return fmt.Errorf("unsupported provisioning dataset %q", dataset)
	}
	pool := s.pool.Pool()
	if pool == nil {
		return ErrNotStarted
	}
	if _, err := pool.Exec(ctx, query, supi); err != nil {
		return fmt.Errorf("delete provisioning dataset %s: %w", dataset, err)
	}
	return nil
}

func (s *Sharded) DeleteProvisionedData(ctx context.Context, supi, dataset string) error {
	shard, err := s.route(supi)
	if err != nil {
		return err
	}
	deleter, ok := shard.(ProvisioningDeleter)
	if !ok {
		return fmt.Errorf("UDR shard does not support provisioning cleanup")
	}
	return deleter.DeleteProvisionedData(ctx, supi, dataset)
}
