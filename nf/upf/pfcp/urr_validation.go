// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package pfcp

import (
	"fmt"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
)

// This release implements the three reporting triggers whose measurement
// and dataplane producers are complete. The values are the exact three-octet
// wire order from TS 29.244 v19.5.0 §8.2.19.
const (
	reportingTriggerPERIO = uint32(0x010000)
	reportingTriggerVOLTH = uint32(0x020000)
	reportingTriggerTIMTH = uint32(0x040000)
	supportedURRTriggers  = reportingTriggerPERIO | reportingTriggerVOLTH | reportingTriggerTIMTH
)

func validateSupportedURRFields(method genpfcp.MeasurementMethod, triggers uint32,
	period *genpfcp.MeasurementPeriod, volume *genpfcp.VolumeThreshold,
	timeThreshold *genpfcp.TimeThreshold) error {
	if method.EVENT != 0 || (method.VOLUM == 0 && method.DURAT == 0) {
		return fmt.Errorf("§8.2.40 Measurement Method %#v is not implemented", method)
	}
	if triggers == 0 || triggers&^supportedURRTriggers != 0 {
		return fmt.Errorf("§8.2.19 Reporting Triggers %#06x are not implemented", triggers)
	}
	if triggers&reportingTriggerPERIO != 0 {
		if period == nil || period.Value == 0 {
			return fmt.Errorf("§8.2.42 Measurement Period is required and positive for PERIO")
		}
	} else if period != nil {
		return fmt.Errorf("§8.2.42 Measurement Period present without PERIO")
	}
	if triggers&reportingTriggerVOLTH != 0 {
		if method.VOLUM == 0 || volume == nil ||
			(volume.UplinkVolume == nil && volume.DownlinkVolume == nil) ||
			volume.TotalVolume != nil {
			return fmt.Errorf("§8.2.13 directional Volume Threshold is required for VOLTH; total-only threshold is not implemented")
		}
	} else if volume != nil {
		return fmt.Errorf("§8.2.13 Volume Threshold present without VOLTH")
	}
	if triggers&reportingTriggerTIMTH != 0 {
		if method.DURAT == 0 || timeThreshold == nil || timeThreshold.Seconds == 0 {
			return fmt.Errorf("§8.2.14 positive Time Threshold and DURAT are required for TIMTH")
		}
	} else if timeThreshold != nil {
		return fmt.Errorf("§8.2.14 Time Threshold present without TIMTH")
	}
	return nil
}

func validateCreateURR(urr *genpfcp.CreateURR) error {
	if urr == nil {
		return fmt.Errorf("nil Create URR")
	}
	if urr.VolumeQuota != nil || urr.EventThreshold != nil || urr.EventQuota != nil ||
		urr.TimeQuota != nil || urr.QuotaHoldingTime != nil || urr.DroppedDLTrafficThreshold != nil ||
		urr.QuotaValidityTime != nil || urr.MonitoringTime != nil ||
		urr.SubsequentVolumeThreshold != nil || urr.SubsequentTimeThreshold != nil ||
		urr.SubsequentVolumeQuota != nil || urr.SubsequentTimeQuota != nil ||
		urr.SubsequentEventThreshold != nil || urr.SubsequentEventQuota != nil ||
		urr.InactivityDetectionTime != nil || len(urr.LinkedURRID) != 0 ||
		urr.MeasurementInformation != nil || urr.TimeQuotaMechanism != nil ||
		len(urr.AggregatedURRs) != 0 || urr.FarIDForQuotaAction != nil ||
		urr.EthernetInactivityTimer != nil || len(urr.AdditionalMonitoringTime) != 0 ||
		urr.NumberOfReports != nil {
		return fmt.Errorf("Create URR-%d contains a field whose dataplane behavior is not implemented", urr.URRID.Value)
	}
	return validateSupportedURRFields(urr.MeasurementMethod, urr.ReportingTriggers.Flags,
		urr.MeasurementPeriod, urr.VolumeThreshold, urr.TimeThreshold)
}

func validateUpdateURR(urr *genpfcp.UpdateURR) error {
	if urr == nil || urr.MeasurementMethod == nil || urr.ReportingTriggers == nil {
		return fmt.Errorf("Update URR is missing merged Measurement Method/Reporting Triggers")
	}
	if urr.VolumeQuota != nil || urr.TimeQuota != nil || urr.EventThreshold != nil ||
		urr.EventQuota != nil || urr.QuotaHoldingTime != nil ||
		urr.DroppedDLTrafficThreshold != nil || urr.QuotaValidityTime != nil ||
		urr.MonitoringTime != nil || urr.MeasurementInformation != nil || len(urr.LinkedURRID) != 0 {
		return fmt.Errorf("Update URR-%d contains a field whose dataplane behavior is not implemented", urr.URRID.Value)
	}
	return validateSupportedURRFields(*urr.MeasurementMethod, urr.ReportingTriggers.Flags,
		urr.MeasurementPeriod, urr.VolumeThreshold, urr.TimeThreshold)
}

func validateCreatedURRs(urrs []genpfcp.CreateURR) error {
	for i := range urrs {
		if err := validateCreateURR(&urrs[i]); err != nil {
			return err
		}
	}
	return nil
}

func validateUpdatedURRs(urrs []genpfcp.UpdateURR) error {
	for i := range urrs {
		if err := validateUpdateURR(&urrs[i]); err != nil {
			return err
		}
	}
	return nil
}
