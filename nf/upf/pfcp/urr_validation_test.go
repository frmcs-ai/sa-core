// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package pfcp

import (
	"testing"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
)

func TestValidateCreateURRSupportedSubset(t *testing.T) {
	period := genpfcp.MeasurementPeriod{Value: 30}
	ul := uint64(1024)
	dl := uint64(2048)
	valid := genpfcp.CreateURR{
		URRID:             genpfcp.URRID{Value: 1},
		MeasurementMethod: genpfcp.MeasurementMethod{DURAT: 1, VOLUM: 1},
		ReportingTriggers: genpfcp.ReportingTriggers{Flags: supportedURRTriggers},
		MeasurementPeriod: &period,
		VolumeThreshold:   &genpfcp.VolumeThreshold{UplinkVolume: &ul, DownlinkVolume: &dl},
		TimeThreshold:     &genpfcp.TimeThreshold{Seconds: 10},
	}
	if err := validateCreateURR(&valid); err != nil {
		t.Fatalf("valid URR rejected: %v", err)
	}

	tests := []struct {
		name string
		edit func(*genpfcp.CreateURR)
	}{
		{"zero trigger", func(u *genpfcp.CreateURR) { u.ReportingTriggers.Flags = 0 }},
		{"unsupported third-octet trigger", func(u *genpfcp.CreateURR) { u.ReportingTriggers.Flags |= 0x000001 }},
		{"PERIO missing period", func(u *genpfcp.CreateURR) { u.MeasurementPeriod = nil }},
		{"VOLTH total-only", func(u *genpfcp.CreateURR) {
			total := uint64(4096)
			u.VolumeThreshold = &genpfcp.VolumeThreshold{TotalVolume: &total}
		}},
		{"TIMTH missing DURAT", func(u *genpfcp.CreateURR) { u.MeasurementMethod.DURAT = 0 }},
		{"unsupported quota", func(u *genpfcp.CreateURR) { u.TimeQuota = &genpfcp.TimeQuota{Value: []byte{0, 0, 0, 1}} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := valid
			tc.edit(&u)
			if err := validateCreateURR(&u); err == nil {
				t.Fatal("unsupported URR accepted")
			}
		})
	}
}
