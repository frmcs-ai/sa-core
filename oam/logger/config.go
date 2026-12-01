// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// LogSchemaVersion is the stable contract carried by every structured record.
const LogSchemaVersion = "mmt.5gc.log/v1"

// LoadConfigFromEnv parses logging policy without silently accepting typos.
// Strict mode is enabled by LOG_STRICT=true or a prod/production deployment
// environment. In strict mode the complete operator policy and its secrets
// must be explicit.
func LoadConfigFromEnv(service string) (Config, error) {
	environment := firstNonEmpty(
		os.Getenv("OTEL_DEPLOYMENT_ENVIRONMENT"),
		os.Getenv("DEPLOYMENT_ENVIRONMENT"),
	)
	production := strings.EqualFold(environment, "prod") ||
		strings.EqualFold(environment, "production")
	strict, err := envBool("LOG_STRICT", production)
	if err != nil {
		return Config{}, err
	}

	if strict {
		for _, key := range []string{"LOG_LEVEL", "LOG_FORMAT", "LOG_PII", "LOG_BUFFER"} {
			if strings.TrimSpace(os.Getenv(key)) == "" {
				return Config{}, fmt.Errorf("logger: %s is required in strict mode", key)
			}
		}
	}

	levelName := envDefault("LOG_LEVEL", "info")
	level, ok := parseLevelStrict(levelName)
	if !ok {
		return Config{}, fmt.Errorf("logger: LOG_LEVEL=%q is invalid (want debug|info|warn|error)", levelName)
	}

	format, err := parseFormatStrict(envDefault("LOG_FORMAT", "json"))
	if err != nil {
		return Config{}, err
	}
	pii, err := parsePIIStrict(envDefault("LOG_PII", "redacted"))
	if err != nil {
		return Config{}, err
	}
	addSource, err := envBool("LOG_SOURCE", false)
	if err != nil {
		return Config{}, err
	}
	bufferSize, err := envPositiveInt("LOG_BUFFER", 4096)
	if err != nil {
		return Config{}, err
	}
	allowUnauthenticatedAdmin, err := envBool("LOG_ADMIN_INSECURE", false)
	if err != nil {
		return Config{}, err
	}
	adminToken, err := loadAdminToken()
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Level:                     level,
		Format:                    format,
		PII:                       pii,
		Service:                   firstNonEmpty(service, os.Getenv("OTEL_SERVICE_NAME"), os.Getenv("SERVICE_NAME")),
		InstanceID:                firstNonEmpty(os.Getenv("SERVICE_INSTANCE_ID"), os.Getenv("POD_NAME"), os.Getenv("HOSTNAME")),
		Version:                   firstNonEmpty(os.Getenv("OTEL_SERVICE_VERSION"), os.Getenv("SERVICE_VERSION")),
		Environment:               environment,
		SchemaVersion:             LogSchemaVersion,
		Salt:                      os.Getenv("LOG_PII_SALT"),
		Out:                       os.Stdout,
		AddSource:                 addSource,
		BufferSize:                bufferSize,
		AdminToken:                adminToken,
		AllowUnauthenticatedAdmin: allowUnauthenticatedAdmin,
		Strict:                    strict,
	}
	cfg = normalizeConfig(cfg)
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// MustConfigFromEnv is the process-bootstrap form of LoadConfigFromEnv.
// Invalid production policy is a startup error rather than a hidden fallback.
func MustConfigFromEnv(service string) Config {
	cfg, err := LoadConfigFromEnv(service)
	if err != nil {
		panic(err)
	}
	return cfg
}

func normalizeConfig(cfg Config) Config {
	if strings.TrimSpace(cfg.Service) == "" {
		cfg.Service = executableServiceName()
	}
	if strings.TrimSpace(cfg.InstanceID) == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "unknown"
		}
		cfg.InstanceID = fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	if strings.TrimSpace(cfg.SchemaVersion) == "" {
		cfg.SchemaVersion = LogSchemaVersion
	}
	if cfg.BufferSize == 0 {
		cfg.BufferSize = 4096
	}
	return cfg
}

func identityArgs(cfg Config) []any {
	args := []any{
		slog.String("log_schema", cfg.SchemaVersion),
		slog.String("service", cfg.Service),
		slog.String("service_instance", cfg.InstanceID),
		// A process-wide component gives every record a useful dynamic
		// level target. Subsystem loggers override it with Component().
		slog.String("component", cfg.Service),
	}
	if cfg.Version != "" {
		args = append(args, slog.String("service_version", cfg.Version))
	}
	if cfg.Environment != "" {
		args = append(args, slog.String("deployment_environment", cfg.Environment))
	}
	return args
}

func loadAdminToken() (string, error) {
	inline := strings.TrimSpace(os.Getenv("LOG_ADMIN_TOKEN"))
	file := strings.TrimSpace(os.Getenv("LOG_ADMIN_TOKEN_FILE"))
	if inline != "" && file != "" {
		return "", fmt.Errorf("logger: set only one of LOG_ADMIN_TOKEN or LOG_ADMIN_TOKEN_FILE")
	}
	if file == "" {
		return inline, nil
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("logger: read LOG_ADMIN_TOKEN_FILE: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("logger: LOG_ADMIN_TOKEN_FILE is empty")
	}
	return token, nil
}

func envPositiveInt(key string, def int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("logger: %s=%q must be a positive integer", key, raw)
	}
	return n, nil
}

func envBool(key string, def bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	switch strings.ToLower(raw) {
	case "1", "t", "true", "y", "yes", "on":
		return true, nil
	case "0", "f", "false", "n", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("logger: %s=%q must be a boolean", key, raw)
	}
}

func parseFormatStrict(raw string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "json":
		return FormatJSON, nil
	case "text":
		return FormatText, nil
	default:
		return 0, fmt.Errorf("logger: LOG_FORMAT=%q is invalid (want json|text)", raw)
	}
}

func parsePIIStrict(raw string) (PIIMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "redacted":
		return PIIRedacted, nil
	case "full":
		return PIIFull, nil
	default:
		return 0, fmt.Errorf("logger: LOG_PII=%q is invalid (want redacted|full)", raw)
	}
}

func envDefault(key, def string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return def
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func executableServiceName() string {
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), filepath.Ext(os.Args[0]))
	name = strings.TrimSuffix(name, ".test")
	if name == "" {
		return "unknown"
	}
	return strings.ToLower(name)
}
