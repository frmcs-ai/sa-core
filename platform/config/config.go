// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package config

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed operator_defaults.json
var operatorDefaultsJSON []byte

type operatorDefaultsDocument struct {
	SchemaVersion int               `json:"schema_version"`
	Description   string            `json:"description"`
	Values        map[string]string `json:"values"`
	SuffixValues  map[string]string `json:"suffix_values"`
}

var (
	operatorDefaultsOnce sync.Once
	operatorDefaults     operatorDefaultsDocument
	operatorSuffixes     []string
	operatorDefaultsErr  error
)

func loadOperatorDefaults() {
	decoder := json.NewDecoder(bytes.NewReader(operatorDefaultsJSON))
	decoder.DisallowUnknownFields()
	operatorDefaultsErr = decoder.Decode(&operatorDefaults)
	if operatorDefaultsErr != nil {
		return
	}
	if operatorDefaults.SchemaVersion != 1 {
		operatorDefaultsErr = fmt.Errorf(
			"config: operator defaults schema_version %d is unsupported",
			operatorDefaults.SchemaVersion,
		)
		return
	}
	if len(operatorDefaults.Values) == 0 || len(operatorDefaults.SuffixValues) == 0 {
		operatorDefaultsErr = fmt.Errorf("config: operator defaults require values and suffix_values")
		return
	}
	for key, value := range operatorDefaults.Values {
		if !validOperatorKey(key) || strings.TrimSpace(value) == "" {
			operatorDefaultsErr = fmt.Errorf("config: invalid or empty operator default %q", key)
			return
		}
	}
	for suffix, value := range operatorDefaults.SuffixValues {
		if !validOperatorSuffix(suffix) || strings.TrimSpace(value) == "" {
			operatorDefaultsErr = fmt.Errorf("config: invalid or empty operator suffix default %q", suffix)
			return
		}
		operatorSuffixes = append(operatorSuffixes, suffix)
	}
	// Longest-first makes suffix resolution deterministic. Overlap is rejected
	// because two deployment policies must never compete for the same key.
	sort.Slice(operatorSuffixes, func(i, j int) bool {
		return len(operatorSuffixes[i]) > len(operatorSuffixes[j])
	})
	for i, suffix := range operatorSuffixes {
		for _, shorter := range operatorSuffixes[i+1:] {
			if strings.HasSuffix(suffix, shorter) {
				operatorDefaultsErr = fmt.Errorf(
					"config: overlapping operator suffix defaults %q and %q", suffix, shorter)
				return
			}
		}
	}
}

func validOperatorKey(value string) bool {
	if value == "" || value[0] < 'A' || value[0] > 'Z' {
		return false
	}
	for _, character := range value {
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
}

func validOperatorSuffix(value string) bool {
	return strings.HasPrefix(value, "_") && validOperatorKey("X"+value)
}

// operatorDefault returns deployment policy from operator_defaults.json.
// Keeping these values outside Go prevents an operational choice from being
// mistaken for a 3GPP/IETF protocol constant during source review.
func operatorDefault(key string) (string, bool) {
	operatorDefaultsOnce.Do(loadOperatorDefaults)
	if operatorDefaultsErr != nil {
		panic(operatorDefaultsErr)
	}
	if value, ok := operatorDefaults.Values[key]; ok {
		return value, true
	}
	for _, suffix := range operatorSuffixes {
		if strings.HasSuffix(key, suffix) {
			return operatorDefaults.SuffixValues[suffix], true
		}
	}
	return "", false
}

// OperatorString returns a mandatory string value from the checked-in
// operator manifest. It is intended for struct literals and other places
// where an environment override is not appropriate at that layer.
func OperatorString(key string) string {
	value, ok := operatorDefault(key)
	if !ok || strings.TrimSpace(value) == "" {
		panic(fmt.Errorf("config: operator default %s is missing or empty", key))
	}
	return value
}

// OperatorDuration returns a mandatory unit-bearing duration from the
// operator manifest. Invalid manifest data is a packaging error and fails
// closed before an NF starts serving traffic.
func OperatorDuration(key string) time.Duration {
	value := OperatorString(key)
	duration, err := time.ParseDuration(value)
	if err != nil {
		panic(fmt.Errorf("config: operator default %s=%q is not a duration: %w", key, value, err))
	}
	return duration
}

// OperatorInt returns a mandatory base-10 integer from the operator manifest.
func OperatorInt(key string) int {
	value := OperatorString(key)
	number, err := strconv.Atoi(value)
	if err != nil {
		panic(fmt.Errorf("config: operator default %s=%q is not an integer: %w", key, value, err))
	}
	return number
}

// OperatorFloat64 returns a mandatory finite floating-point deployment value
// from the operator manifest.
func OperatorFloat64(key string) float64 {
	value := OperatorString(key)
	number, err := strconv.ParseFloat(value, 64)
	if err != nil {
		panic(fmt.Errorf("config: operator default %s=%q is not a float64: %w", key, value, err))
	}
	if math.IsNaN(number) || math.IsInf(number, 0) {
		panic(fmt.Errorf("config: operator default %s=%q must be finite", key, value))
	}
	return number
}

// OperatorBool returns a mandatory Boolean deployment value from the
// operator manifest.
func OperatorBool(key string) bool {
	value := strings.ToLower(strings.TrimSpace(OperatorString(key)))
	switch value {
	case "1", "t", "true", "y", "yes", "on":
		return true
	case "0", "f", "false", "n", "no", "off":
		return false
	default:
		panic(fmt.Errorf("config: operator default %s=%q is not a bool", key, value))
	}
}

// String returns the env var if set and non-empty, otherwise the default.
func String(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	if v, ok := operatorDefault(key); ok {
		return v
	}
	return def
}

// MustString returns the env var or panics if unset/empty. Use for required
// secrets and DSNs that have no sane default.
func MustString(key string) string {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		panic(fmt.Errorf("config: required env %s is unset or empty", key))
	}
	return v
}

// Int returns the env var parsed as int, or the default if unset/empty.
// Returns an error if the env value is set but not parseable as int.
func Int(key string, def int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		if configured, exists := operatorDefault(key); exists {
			v = configured
		} else {
			return def, nil
		}
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("config: %s=%q is not an int: %w", key, v, err)
	}
	return n, nil
}

// Int32 is Int but for int32 (Postgres pool limits etc. are int32).
func Int32(key string, def int32) (int32, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		if configured, exists := operatorDefault(key); exists {
			v = configured
		} else {
			return def, nil
		}
	}
	n, err := strconv.ParseInt(v, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("config: %s=%q is not an int32: %w", key, v, err)
	}
	return int32(n), nil
}

// Int64 returns the env var parsed as a base-10 int64, or the default.
func Int64(key string, def int64) (int64, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		if configured, exists := operatorDefault(key); exists {
			v = configured
		} else {
			return def, nil
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("config: %s=%q is not an int64: %w", key, v, err)
	}
	return n, nil
}

// Duration returns the env var parsed by time.ParseDuration, or the default.
// Unitful values are required ("30s", "5m"), not bare numbers.
func Duration(key string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		if configured, exists := operatorDefault(key); exists {
			v = configured
		} else {
			return def, nil
		}
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("config: %s=%q is not a duration (e.g. 30s, 5m): %w", key, v, err)
	}
	return d, nil
}

// Float64 returns the env var parsed as float64, or the default if
// unset/empty. Errors if the env value is set but unparseable.
func Float64(key string, def float64) (float64, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		if configured, exists := operatorDefault(key); exists {
			v = configured
		} else {
			return def, nil
		}
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("config: %s=%q is not a float64: %w", key, v, err)
	}
	return f, nil
}

// Bool returns true for {1,t,true,y,yes,on}, false for {0,f,false,n,no,off}
// (case-insensitive). Empty or unset returns the default. Any other value
// is an error.
func Bool(key string, def bool) (bool, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		if configured, exists := operatorDefault(key); exists {
			v = configured
		} else {
			return def, nil
		}
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "t", "true", "y", "yes", "on":
		return true, nil
	case "0", "f", "false", "n", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("config: %s=%q is not a bool (use true/false/1/0/yes/no)", key, v)
	}
}
