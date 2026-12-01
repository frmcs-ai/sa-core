// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package lifecycle orchestrates ordered startup and shutdown of the
// process's long-lived components.
//
// Every long-lived dependency in an NF (DB pool, Valkey client, NRF
// heartbeater, SCTP listener, HTTP server, ...) implements the Component
// interface. A Manager Registers them in declared order and Runs the
// process — starting components in order, blocking until SIGTERM or
// context cancel, then Stopping them in REVERSE order with a deadline.
//
// Reverse-order shutdown matters because earlier components are
// foundational: the SCTP listener must stop accepting connections
// BEFORE the DB pool is closed, otherwise a still-handling NAS message
// gets a "pool closed" error mid-procedure.
//
// Two failure modes are handled explicitly:
//
//   - One component's Start fails → already-Started components are
//     Stopped in reverse before Run returns the error. No partial
//     "half-up" state.
//   - Shutdown exceeds ShutdownTimeout → Stop calls receive a canceled
//     context. Components that respect ctx will hurry; those that
//     don't will be reported but not forced-killed (the process will
//     exit anyway when Run returns).
package lifecycle
