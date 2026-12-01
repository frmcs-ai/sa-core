.PHONY: all build test test-race vet fmt tidy check \
        gen-sbi gen-sbi-drift gen-ngap gen-ngap-drift gen-s1ap gen-s1ap-drift \
        gen-nas gen-nas-drift gen-pfcp gen-pfcp-drift \
        gen-all gen-drift speccheck

GO        ?= go
PKGS      ?= ./...
GO_MODULE ?= github.com/makemytechnology/mmt-studio-core

all: fmt vet test

build:
	$(GO) build $(PKGS)

test:
	$(GO) test -count=1 $(PKGS)

test-race:
	$(GO) test -race -count=1 $(PKGS)

vet:
	$(GO) vet $(PKGS)

fmt:
	$(GO) fmt $(PKGS)

tidy:
	$(GO) mod tidy

check: fmt vet test-race

# Regenerate codecs/gen/sbi/* from codecs/api/sbi/REL19/*.yaml.
# Requires `oapi-codegen` on PATH, PINNED to the version that produced
# the checked-in output:
#   go install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@$(OAPI_CODEGEN_VERSION)
#
# The pin is load-bearing, not hygiene. @latest regenerates all 31
# packages with whatever the generator does today, so a one-field spec
# change arrives as an ~8,000-line diff with the real change buried in
# it — which is both unreviewable and a silent way to ship a generator
# upgrade nobody decided on. Bump this deliberately, in its own commit.
OAPI_CODEGEN_VERSION := v2.7.2
gen-sbi:
	$(GO) -C codecs/tools/sbigen run . \
	  --root $(CURDIR) \
	  --module $(GO_MODULE) \
	  --api codecs/api/sbi/REL19 \
	  --output codecs/gen/sbi

# CI gate: regen and fail if generated output drifts from what's checked in.
gen-sbi-drift: gen-sbi
	@git diff --exit-code codecs/gen/sbi \
	  || (echo "codecs/gen/sbi drift — re-run 'make gen-sbi' and commit"; exit 1)

# Regenerate codecs/gen/{ngap,s1ap}/ from codecs/api/asn1/{ngap,s1ap}/.
# Driven via the go.work workspace — resolves github.com/makemytechnology/asn1go locally.
NGAP_INPUTS := $(wildcard codecs/api/asn1/ngap/*.asn)
S1AP_INPUTS := $(wildcard codecs/api/asn1/s1ap/*.asn)

gen-ngap:
	$(GO) run github.com/makemytechnology/asn1go/cmd/asn1go \
	  --module github.com/makemytechnology/asn1go \
	  --output codecs/gen/ngap \
	  --package ngap \
	  $(NGAP_INPUTS)

gen-ngap-drift: gen-ngap
	@git diff --exit-code codecs/gen/ngap \
	  || (echo "codecs/gen/ngap drift — re-run 'make gen-ngap' and commit"; exit 1)

gen-s1ap:
	$(GO) run github.com/makemytechnology/asn1go/cmd/asn1go \
	  --module github.com/makemytechnology/asn1go \
	  --output codecs/gen/s1ap \
	  --package s1ap \
	  $(S1AP_INPUTS)

gen-s1ap-drift: gen-s1ap
	@git diff --exit-code codecs/gen/s1ap \
	  || (echo "codecs/gen/s1ap drift — re-run 'make gen-s1ap' and commit"; exit 1)

# Regenerate codecs/gen/nas/ from codecs/api/tlv/nas/.
gen-nas:
	$(GO) run github.com/makemytechnology/nasgen/cmd/nasgen \
	  --definitions codecs/api/tlv/nas \
	  --output codecs/gen/nas \
	  --package nas

gen-nas-drift: gen-nas
	@git diff --exit-code codecs/gen/nas \
	  || (echo "codecs/gen/nas drift — re-run 'make gen-nas' and commit"; exit 1)

# Regenerate codecs/gen/pfcp/ from codecs/api/tlv/pfcp/.
gen-pfcp:
	$(GO) run github.com/makemytechnology/pfcpgen/cmd/pfcpgen \
	  --definitions codecs/api/tlv/pfcp \
	  --output codecs/gen/pfcp \
	  --package pfcp

gen-pfcp-drift: gen-pfcp
	@git diff --exit-code codecs/gen/pfcp \
	  || (echo "codecs/gen/pfcp drift — re-run 'make gen-pfcp' and commit"; exit 1)

# Aggregate: regenerate everything. Useful after spec/YAML updates.
gen-all: gen-sbi gen-ngap gen-s1ap gen-nas gen-pfcp

# Aggregate CI gate: regenerate everything and fail if anything drifts.
gen-drift: gen-sbi-drift gen-ngap-drift gen-s1ap-drift gen-nas-drift gen-pfcp-drift

# Verify every TS/RFC §-citation in code against local PDFs.
speccheck:
	$(GO) run ./cmd/speccheck

# --- deployment -------------------------------------------------------------
CHART := deploy/helm/charts/mmt-5gc
ENV   ?= dev

# Regenerate the chart's values.yaml from the kustomize base (source of truth).
helm-values:
	python3 deploy/helm/gen-values.py

# Helm-free structural checks (NF parity, YAML, template balance). No helm.
helm-verify-offline:
	python3 deploy/helm/verify-offline.py

# Lint + render the core Helm chart against every env overlay. Requires helm.
helm-verify:
	helm lint $(CHART)
	@for e in dev local prod; do \
		echo "== helm template ($$e) =="; \
		helm template mmt-5gc $(CHART) -f $(CHART)/values/$$e.yaml >/dev/null || exit 1; \
	done
	@echo "helm-verify OK"

# Standalone bring-up (kustomize by default; add HELM=1 for the chart).
deploy:
	./deploy/deploy.sh --env $(ENV) $(if $(HELM),--helm,)
