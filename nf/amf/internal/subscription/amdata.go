// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package subscription contains the AMF's narrowed view of Access and
// Mobility Subscription Data.  It is shared by the Nudm_SDM client and the
// GMM procedure without coupling either package to the other's transport or
// state-machine implementation.
package subscription

// SNSSAI is one subscribed S-NSSAI from the Nssai attribute of
// AccessAndMobilitySubscriptionData (local TS 29.503 V19.6.0
// clause 6.1.6.2.4, using the TS 29.571 Snssai data type).
type SNSSAI struct {
	SST int
	SD  string
}

// AccessAndMobilityData is the subset of Nudm_SDM am-data consumed during
// registration.  All fields originate in the UDR record provisioned for the
// SUPI; there are intentionally no in-process defaults.
type AccessAndMobilityData struct {
	UEAMBRUplinkBPS   uint64
	UEAMBRDownlinkBPS uint64
	DefaultSNSSAIs    []SNSSAI
	SingleSNSSAIs     []SNSSAI
}
