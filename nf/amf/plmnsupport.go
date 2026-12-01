// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
)

type plmnSupportConfig struct {
	PLMN    string             `json:"plmn"`
	SNSSAIs []plmnSNSSAIConfig `json:"snssais"`
}

type plmnSNSSAIConfig struct {
	SST uint8   `json:"sst"`
	SD  *string `json:"sd,omitempty"`
}

// parsePLMNSupportList maps the operator's explicit configuration one-for-one
// to the mandatory PLMN Support List in NG SETUP RESPONSE. Local TS 38.413
// v19.2.0 clause 9.2.6.2 makes Slice Support List mandatory for each PLMN
// Support Item; the locally generated ASN.1 binds the two list sizes to
// maxnoofPLMNs and maxnoofSliceItems. Local TS 23.003 v19.6.0 clause 28.4.2
// defines S-NSSAI as an 8-bit SST plus an optional 24-bit SD. No PLMN or slice
// is synthesized when configuration is absent or incomplete.
func parsePLMNSupportList(raw string) ([]ngap.PLMNSupport, error) {
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var configured []plmnSupportConfig
	if err := decoder.Decode(&configured); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("must contain exactly one JSON value")
	}
	if len(configured) < 1 || len(configured) > genngap.MaxnoofPLMNs {
		return nil, fmt.Errorf("PLMN count must be 1..%d", genngap.MaxnoofPLMNs)
	}

	seenPLMNs := make(map[string]struct{}, len(configured))
	result := make([]ngap.PLMNSupport, 0, len(configured))
	for index, item := range configured {
		plmn, err := hex.DecodeString(item.PLMN)
		if err != nil || len(plmn) != 3 {
			return nil, fmt.Errorf("entry %d PLMN must be exactly three hexadecimal octets", index)
		}
		plmnKey := string(plmn)
		if _, exists := seenPLMNs[plmnKey]; exists {
			return nil, fmt.Errorf("entry %d duplicates a PLMN", index)
		}
		seenPLMNs[plmnKey] = struct{}{}
		if len(item.SNSSAIs) < 1 || len(item.SNSSAIs) > genngap.MaxnoofSliceItems {
			return nil, fmt.Errorf("entry %d S-NSSAI count must be 1..%d", index, genngap.MaxnoofSliceItems)
		}

		seenSlices := make(map[string]struct{}, len(item.SNSSAIs))
		slices := make([]ngap.SNSSAI, 0, len(item.SNSSAIs))
		for sliceIndex, configuredSlice := range item.SNSSAIs {
			var sd []byte
			if configuredSlice.SD != nil {
				decoded, decodeErr := hex.DecodeString(*configuredSlice.SD)
				if decodeErr != nil || len(decoded) != 3 {
					return nil, fmt.Errorf("entry %d S-NSSAI %d SD must be exactly three hexadecimal octets", index, sliceIndex)
				}
				// TS 23.003 clause 28.4.2 reserves FFFFFF for "no SD"; the
				// NGAP representation for that meaning is an absent SD field.
				if strings.EqualFold(*configuredSlice.SD, "ffffff") {
					return nil, fmt.Errorf("entry %d S-NSSAI %d reserved SD ffffff must be omitted", index, sliceIndex)
				}
				sd = decoded
			}
			key := fmt.Sprintf("%d:%x", configuredSlice.SST, sd)
			if _, exists := seenSlices[key]; exists {
				return nil, fmt.Errorf("entry %d duplicates S-NSSAI %d", index, sliceIndex)
			}
			seenSlices[key] = struct{}{}
			slices = append(slices, ngap.SNSSAI{SST: configuredSlice.SST, SD: sd})
		}
		result = append(result, ngap.PLMNSupport{PLMN: plmn, SNSSAIs: slices})
	}
	return result, nil
}
