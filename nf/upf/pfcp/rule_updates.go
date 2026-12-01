package pfcp

import (
	"fmt"
	"net"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// TS 29.244 §7.5.4.2/.4/.5: omitted conditional Update fields preserve
// existing configuration; a supplied PDI replaces the previous PDI. Saved
// definitions are immutable decoded codec values in transaction-local maps.
func prefer[T any](value, previous *T) *T {
	if value != nil {
		return value
	}
	return previous
}

func rememberCreatedRules(s *HandlerSession, pdrs []gen.CreatePDR, qers []gen.CreateQER, urrs []gen.CreateURR, chosen map[int]uint32, n3 uint32) {
	if s.pdrRules == nil {
		s.pdrRules = make(map[uint16]gen.UpdatePDR)
	}
	if s.qerRules == nil {
		s.qerRules = make(map[uint32]gen.UpdateQER)
	}
	if s.urrRules == nil {
		s.urrRules = make(map[uint32]gen.UpdateURR)
	}
	for i, c := range pdrs {
		pdi := c.PDI
		if teid, ok := chosen[i]; ok {
			pdi.FTEID = &runtime.FTEID{TEID: teid, IPv4: net.IPv4(byte(n3>>24), byte(n3>>16), byte(n3>>8), byte(n3)).To4()}
		}
		s.pdrRules[c.PDRID.Value] = gen.UpdatePDR{PDRID: c.PDRID, Precedence: &c.Precedence, PDI: &pdi, OuterHeaderRemoval: c.OuterHeaderRemoval, FARID: c.FARID, URRID: c.URRID, QERID: c.QERID, ActivatePredefinedRules: c.ActivatePredefinedRules, ActivationTime: c.ActivationTime, DeactivationTime: c.DeactivationTime}
	}
	for _, c := range qers {
		s.qerRules[c.QERID.Value] = gen.UpdateQER{QERID: c.QERID, QERCorrelationID: c.QERCorrelationID, GateStatus: &c.GateStatus, MBR: c.MBR, GBR: c.GBR, PacketRate: c.PacketRate, DLFlowLevelMarking: c.DLFlowLevelMarking, QFI: c.QFI, RQI: c.RQI, PagingPolicyIndicator: c.PagingPolicyIndicator, AveragingWindow: c.AveragingWindow}
	}
	for _, c := range urrs {
		s.urrRules[c.URRID.Value] = gen.UpdateURR{URRID: c.URRID, MeasurementMethod: &c.MeasurementMethod, ReportingTriggers: &c.ReportingTriggers, MeasurementPeriod: c.MeasurementPeriod, VolumeThreshold: c.VolumeThreshold, VolumeQuota: c.VolumeQuota, TimeThreshold: c.TimeThreshold, TimeQuota: c.TimeQuota, EventThreshold: c.EventThreshold, EventQuota: c.EventQuota, QuotaHoldingTime: c.QuotaHoldingTime, DroppedDLTrafficThreshold: c.DroppedDLTrafficThreshold, QuotaValidityTime: c.QuotaValidityTime, MonitoringTime: c.MonitoringTime, MeasurementInformation: c.MeasurementInformation, LinkedURRID: c.LinkedURRID}
	}
}

func prepareRuleUpdates(s *HandlerSession, req *gen.SessionModificationRequest, chosen map[int]uint32, n3 uint32) error {
	for _, c := range req.CreatePDR {
		if _, ok := s.pdrRules[c.PDRID.Value]; ok {
			return fmt.Errorf("Create PDR %d already exists", c.PDRID.Value)
		}
	}
	for _, c := range req.CreateQER {
		if _, ok := s.qerRules[c.QERID.Value]; ok {
			return fmt.Errorf("Create QER %d already exists", c.QERID.Value)
		}
	}
	for _, c := range req.CreateURR {
		if _, ok := s.urrRules[c.URRID.Value]; ok {
			return fmt.Errorf("Create URR %d already exists", c.URRID.Value)
		}
	}
	rememberCreatedRules(s, req.CreatePDR, req.CreateQER, req.CreateURR, chosen, n3)
	for i := range req.UpdatePDR {
		u := &req.UpdatePDR[i]
		old, ok := s.pdrRules[u.PDRID.Value]
		if !ok {
			return fmt.Errorf("Update PDR %d does not exist", u.PDRID.Value)
		}
		u.Precedence = prefer(u.Precedence, old.Precedence)
		u.PDI = prefer(u.PDI, old.PDI)
		u.FARID = prefer(u.FARID, old.FARID)
		u.OuterHeaderRemoval = prefer(u.OuterHeaderRemoval, old.OuterHeaderRemoval)
		if len(u.QERID) == 0 {
			u.QERID = old.QERID
		}
		if len(u.URRID) == 0 {
			u.URRID = old.URRID
		}
		if len(u.ActivatePredefinedRules) == 0 {
			u.ActivatePredefinedRules = old.ActivatePredefinedRules
		}
		u.ActivationTime = prefer(u.ActivationTime, old.ActivationTime)
		u.DeactivationTime = prefer(u.DeactivationTime, old.DeactivationTime)
		s.pdrRules[u.PDRID.Value] = *u
	}
	for i := range req.UpdateQER {
		u := &req.UpdateQER[i]
		old, ok := s.qerRules[u.QERID.Value]
		if !ok {
			return fmt.Errorf("Update QER %d does not exist", u.QERID.Value)
		}
		u.QERCorrelationID = prefer(u.QERCorrelationID, old.QERCorrelationID)
		u.GateStatus = prefer(u.GateStatus, old.GateStatus)
		u.MBR = prefer(u.MBR, old.MBR)
		u.GBR = prefer(u.GBR, old.GBR)
		u.PacketRate = prefer(u.PacketRate, old.PacketRate)
		u.DLFlowLevelMarking = prefer(u.DLFlowLevelMarking, old.DLFlowLevelMarking)
		u.QFI = prefer(u.QFI, old.QFI)
		u.RQI = prefer(u.RQI, old.RQI)
		u.PagingPolicyIndicator = prefer(u.PagingPolicyIndicator, old.PagingPolicyIndicator)
		u.AveragingWindow = prefer(u.AveragingWindow, old.AveragingWindow)
		s.qerRules[u.QERID.Value] = *u
	}
	for i := range req.UpdateURR {
		u := &req.UpdateURR[i]
		old, ok := s.urrRules[u.URRID.Value]
		if !ok {
			return fmt.Errorf("Update URR %d does not exist", u.URRID.Value)
		}
		u.MeasurementMethod = prefer(u.MeasurementMethod, old.MeasurementMethod)
		u.ReportingTriggers = prefer(u.ReportingTriggers, old.ReportingTriggers)
		u.MeasurementPeriod = prefer(u.MeasurementPeriod, old.MeasurementPeriod)
		u.VolumeThreshold = prefer(u.VolumeThreshold, old.VolumeThreshold)
		u.VolumeQuota = prefer(u.VolumeQuota, old.VolumeQuota)
		u.TimeThreshold = prefer(u.TimeThreshold, old.TimeThreshold)
		u.TimeQuota = prefer(u.TimeQuota, old.TimeQuota)
		u.EventThreshold = prefer(u.EventThreshold, old.EventThreshold)
		u.EventQuota = prefer(u.EventQuota, old.EventQuota)
		u.QuotaHoldingTime = prefer(u.QuotaHoldingTime, old.QuotaHoldingTime)
		u.DroppedDLTrafficThreshold = prefer(u.DroppedDLTrafficThreshold, old.DroppedDLTrafficThreshold)
		u.QuotaValidityTime = prefer(u.QuotaValidityTime, old.QuotaValidityTime)
		u.MonitoringTime = prefer(u.MonitoringTime, old.MonitoringTime)
		u.MeasurementInformation = prefer(u.MeasurementInformation, old.MeasurementInformation)
		if len(u.LinkedURRID) == 0 {
			u.LinkedURRID = old.LinkedURRID
		}
		s.urrRules[u.URRID.Value] = *u
	}
	for _, r := range req.RemovePDR {
		if _, ok := s.pdrRules[r.PDRID.Value]; !ok {
			return fmt.Errorf("Remove PDR %d does not exist", r.PDRID.Value)
		}
		delete(s.pdrRules, r.PDRID.Value)
	}
	for _, r := range req.RemoveQER {
		if _, ok := s.qerRules[r.QERID.Value]; !ok {
			return fmt.Errorf("Remove QER %d does not exist", r.QERID.Value)
		}
		delete(s.qerRules, r.QERID.Value)
	}
	for _, r := range req.RemoveURR {
		if _, ok := s.urrRules[r.URRID.Value]; !ok {
			return fmt.Errorf("Remove URR %d does not exist", r.URRID.Value)
		}
		delete(s.urrRules, r.URRID.Value)
	}
	return nil
}
