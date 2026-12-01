// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package subscription

import "fmt"

// DNNInfo is one DNN authorized for a subscribed S-NSSAI. The default flag
// is the UDR-provisioned defaultDnnIndicator; the AMF never invents a DNN.
type DNNInfo struct {
	DNN     string
	Default bool
}

// SMFSelectionData is the validated subset of the Nudm_SDM
// SmfSelectionSubscriptionData resource used by PDU Session Establishment
// (local TS 29.503 V19.6.0 clause 5.2.2.3 and TS 23.502 V19.6.0 clause
// 4.3.2.2.1). All entries originate in the tester-provisioned UDR record.
type SMFSelectionData struct {
	DNNsBySNSSAI map[SNSSAI][]DNNInfo
}

// SelectDNN validates a UE-requested DNN against the selected slice, or uses
// the one subscription entry marked as default when the UE omitted DNN.
// Missing, ambiguous and unsubscribed data fail closed.
func (d SMFSelectionData) SelectDNN(snssai SNSSAI, requested string) (string, error) {
	infos, ok := d.DNNsBySNSSAI[snssai]
	if !ok || len(infos) == 0 {
		return "", fmt.Errorf("no SMF-selection subscription for S-NSSAI sst=%d sd=%q", snssai.SST, snssai.SD)
	}
	if requested != "" {
		for _, info := range infos {
			if info.DNN == requested {
				return info.DNN, nil
			}
		}
		return "", fmt.Errorf("DNN %q is not subscribed for S-NSSAI sst=%d sd=%q", requested, snssai.SST, snssai.SD)
	}
	selected := ""
	for _, info := range infos {
		if !info.Default {
			continue
		}
		if selected != "" {
			return "", fmt.Errorf("multiple default DNNs for S-NSSAI sst=%d sd=%q", snssai.SST, snssai.SD)
		}
		selected = info.DNN
	}
	if selected == "" {
		return "", fmt.Errorf("no default DNN for S-NSSAI sst=%d sd=%q", snssai.SST, snssai.SD)
	}
	return selected, nil
}
