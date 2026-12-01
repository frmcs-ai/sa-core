// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package config is a small set of typed env-variable readers.
//
// Every platform package owns its own typed Config struct and loads it
// from os.Getenv via the helpers here. There is no reflection-based
// auto-binder by design: the call sites stay greppable and the failure
// modes (typo'd var name, wrong default) surface at compile time, not
// at startup.
//
// Convention:
//
//   - String/Int/Duration/Bool take a key + default. Use these for
//     optional config (the common case).
//   - MustString panics if the key is unset or empty. Use for required
//     config — typically credentials and DSNs.
//   - Each typed reader logs the resolved value to slog at Debug level
//     (without redacting) so operators can trace where a value came
//     from. PII keys (DSN, salt, password) should NOT be read with the
//     visible-log variants; use MustString for those — its log line
//     reports only the var name, not the value.
package config
