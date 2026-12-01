// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the AF's application-facing trigger API.
// The AF is the NF service consumer of Npcf_PolicyAuthorization
// (TS 29.514): a northbound application requests QoS for a media flow,
// the AF translates it into an AppSessionContext and drives the PCF.
//
// The trigger API here is the AF's own (non-3GPP) application-facing
// surface; the southbound Npcf_PolicyAuthorization exchange it fans out
// to is the standardized part. AF-local session records live in UDSF
// (realm=af, storage=af-sessions) so any AF replica can terminate a
// session the pod that created it never sees again.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	"github.com/makemytechnology/mmt-studio-core/nf/af/internal/client"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
	causeUpstream = "SYSTEM_FAILURE"
)

// UDSF realm/storage for AF session records.
const (
	realm   = "af"
	storage = "af-sessions"
)

// PCFClient is the narrow Npcf_PolicyAuthorization surface the AF needs.
type PCFClient interface {
	CreateAppSession(ctx context.Context, asc pa.AppSessionContext) (string, error)
	UpdateAppSession(ctx context.Context, appSessionID string, upd pa.AppSessionContextUpdateData) (*pa.AppSessionContext, error)
	DeleteAppSession(ctx context.Context, appSessionID string) error
}

// StateClient is the narrow platform/state surface the AF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
}

// QoSRequest is the AF's northbound trigger: an application asks for
// QoS authorization for a media flow. Deliberately small — the media
// knobs the PCF turns into PCC rules.
type QoSRequest struct {
	NotifURI string `json:"notifUri"`
	AfAppID  string `json:"afAppId,omitempty"`
	Supi     string `json:"supi,omitempty"`
	Dnn      string `json:"dnn,omitempty"`
	Snssai   *struct {
		Sst int    `json:"sst"`
		Sd  string `json:"sd,omitempty"`
	} `json:"snssai,omitempty"`
	MediaType string `json:"mediaType,omitempty"` // AUDIO/VIDEO/DATA/...
	MarBwUl   string `json:"marBwUl,omitempty"`   // e.g. "10 Mbps"
	MarBwDl   string `json:"marBwDl,omitempty"`
	// Flows are the per-media service data flows (5-tuples). Each one
	// becomes a MediaSubComponent (TS 29.514 §5.6.2.8) with fNum
	// sequential from 1 and an fDescs IPFilterRule string, which the
	// PCF turns into one dynamic PCC rule per flow. Absent ⇒ the legacy
	// bandwidth-only media component, byte-identical on the wire.
	Flows []FlowSpec `json:"flows,omitempty"`
	// Routing is the AF influence-on-traffic-routing input (TS 23.502
	// §4.3.6.2): the target DNAI (plus routing profile and/or explicit
	// N6 route). It becomes an "afRoutReq" AfRoutingRequirement
	// (TS 29.514 §5.6.2.13) — on the MediaComponent when the request
	// carries Flows (SDF-associated routing, §4.2.2.8: the
	// media-component level takes precedence), on the
	// AppSessionContextReqData otherwise. Absent ⇒ byte-identical
	// legacy wire shape.
	Routing *RoutingSpec `json:"routing,omitempty"`
	// SubscribeEvents are the Npcf_PolicyAuthorization events the
	// northbound application wants notified (TS 29.514 §5.6.3.7 AfEvent —
	// e.g. SUCCESSFUL_RESOURCES_ALLOCATION / FAILED_RESOURCES_ALLOCATION,
	// so an IMS P-CSCF / MCX server can gate SIP preconditions on the
	// dedicated bearer being ready). When present, the AF subscribes via
	// the "evSubsc" attribute (§5.6.2.6) and advertises a callback URI it
	// serves itself — see the design note on ascFromRequestWithCallback.
	// Absent ⇒ byte-identical legacy wire shape (no evSubsc).
	SubscribeEvents []string `json:"subscribeEvents,omitempty"`
	// McpttId / McVideoId mark the session mission-critical (TS 29.514
	// §4.2.2.19 "Invocation of MCPTT" / §4.2.2.20 "Invocation of
	// MCVideo") — the MCX server (e.g. the FRMCS VAS) sets the MC
	// service identity here and the PCF prioritizes the session: MC
	// 5QIs 65/67/70 (TS 23.501 Table 5.7.4-1) and pre-emption-capable
	// ARP (§5.7.2.2). ResPrio is the TS 29.514 §5.6.3.4
	// ReservPriority ("PRIO_1" lowest … "PRIO_16" highest); absent ⇒
	// the PCF's MC default. Absent all three ⇒ byte-identical legacy
	// wire shape.
	McpttId   string `json:"mcpttId,omitempty"`
	McVideoId string `json:"mcVideoId,omitempty"`
	// McDataId marks an MCData session (TS 23.282); the PCF derives
	// the MC data 5QI 70 (non-GBR). Internal-AF field — TS 29.514 has
	// no standardized MCData invocation attribute.
	McDataId string `json:"mcDataId,omitempty"`
	ResPrio  string `json:"resPrio,omitempty"`
}

// RoutingSpec is the northbound traffic-routing requirement: where
// (DNAI) and how (routing profile and/or explicit N6 tunnel endpoint)
// the associated traffic should be routed. Mirrors TS 29.571
// §5.4.4.15 RouteToLocation: at least one of RouteProfId / RouteIpv4
// must be present.
type RoutingSpec struct {
	Dnai        string `json:"dnai"`
	RouteProfId string `json:"routeProfId,omitempty"`
	// RouteIpv4/RoutePort are the explicit N6 routing information
	// (TS 29.571 §5.4.4.16 RouteInformation: tunnel endpoint in the
	// data network; portNumber is mandatory when routeInfo is sent).
	RouteIpv4 string `json:"routeIpv4,omitempty"`
	RoutePort int    `json:"routePort,omitempty"`
}

// validate rejects RoutingSpecs that would violate the TS 29.571
// RouteToLocation / RouteInformation presence rules.
func (r RoutingSpec) validate() error {
	if r.Dnai == "" {
		return errors.New("routing.dnai is mandatory")
	}
	if r.RouteProfId == "" && r.RouteIpv4 == "" {
		return errors.New("routing needs routeProfId and/or routeIpv4 (TS 29.571 §5.4.4.15 NOTE)")
	}
	if r.RouteIpv4 != "" && (r.RoutePort < 1 || r.RoutePort > 65535) {
		return fmt.Errorf("routing.routePort must be 1..65535 when routeIpv4 is set, got %d", r.RoutePort)
	}
	return nil
}

// afRoutReq renders the TS 29.514 §5.6.2.13 AfRoutingRequirement.
func (r RoutingSpec) afRoutReq() *pa.AfRoutingRequirement {
	loc := common.RouteToLocation{Dnai: common.Dnai(r.Dnai)}
	if r.RouteProfId != "" {
		p := r.RouteProfId
		loc.RouteProfId = &p
	}
	if r.RouteIpv4 != "" {
		ip := common.Ipv4Addr(r.RouteIpv4)
		loc.RouteInfo = &common.RouteInformation{
			Ipv4Addr:   &ip,
			PortNumber: common.Uinteger(r.RoutePort),
		}
	}
	locs := []common.RouteToLocation{loc}
	return &pa.AfRoutingRequirement{RouteToLocs: &locs}
}

// FlowSpec is one northbound service-data-flow 5-tuple plus its
// per-flow bandwidth. The AF renders it into an IPFilterRule flow
// description (TS 29.514 §5.6.3.2: FlowDescription contains an
// IPFilterRule per IETF RFC 6733 clause 4.3) in the downlink ("out",
// network → UE) direction.
type FlowSpec struct {
	Proto   int    `json:"proto,omitempty"`   // IP protocol number 1..255; 0/absent = any ("ip")
	Src     string `json:"src,omitempty"`     // network-side addr[/len]; ""/"any" = any
	SrcPort string `json:"srcPort,omitempty"` // "port" or "lo-hi"; "" = any
	Dst     string `json:"dst,omitempty"`     // UE-side addr[/len]; ""/"any" = any
	DstPort string `json:"dstPort,omitempty"` // "port" or "lo-hi"; "" = any
	MarBwUl string `json:"marBwUl,omitempty"` // per-flow bandwidth; falls back to the component's
	MarBwDl string `json:"marBwDl,omitempty"`
}

// renderDesc renders the FlowSpec as one IPFilterRule flow description
// in the DL ("out") direction:
//
//	permit out <proto|ip> from <src|any> [srcPort] to <dst|any> [dstPort]
//
// Grammar cross-reference: this string MUST parse with the core's
// IPFilterRule consumers — the SMF's parseFlowDesc
// (nf/smf/internal/server/qosflow.go), which receives it verbatim via
// the PCC rules the PCF derives from medSubComps.fDescs
// (nf/pcf/internal/server/pccrules.go mediaComponentRules). The SMF
// mirrors the "out" description to derive the UL filter, so the AF
// sends the DL description only.
func (f FlowSpec) renderDesc() string {
	proto := "ip"
	if f.Proto > 0 {
		proto = strconv.Itoa(f.Proto)
	}
	addr := func(a string) string {
		if a == "" {
			return "any"
		}
		return a
	}
	port := func(p string) string {
		if p == "" {
			return ""
		}
		return " " + p
	}
	return fmt.Sprintf("permit out %s from %s%s to %s%s",
		proto, addr(f.Src), port(f.SrcPort), addr(f.Dst), port(f.DstPort))
}

// validate rejects FlowSpecs that would render into a flow description
// the SMF-side IPFilterRule parser cannot consume.
func (f FlowSpec) validate() error {
	if f.Proto < 0 || f.Proto > 255 {
		return fmt.Errorf("proto must be 0..255, got %d", f.Proto)
	}
	for name, p := range map[string]string{"srcPort": f.SrcPort, "dstPort": f.DstPort} {
		if p == "" {
			continue
		}
		for _, part := range strings.SplitN(p, "-", 2) {
			v, err := strconv.Atoi(part)
			if err != nil || v < 0 || v > 65535 {
				return fmt.Errorf("%s must be \"port\" or \"lo-hi\" (0..65535), got %q", name, p)
			}
		}
	}
	for name, a := range map[string]string{"src": f.Src, "dst": f.Dst} {
		if strings.ContainsAny(a, " \t") {
			return fmt.Errorf("%s must be a single addr[/len] token, got %q", name, a)
		}
	}
	return nil
}

// AFSession is the UDSF-persisted AF session record: the northbound
// request plus the PCF app-session ID the AF opened for it. Any replica
// can terminate the session from this — and any replica can fold in the
// PCF's event notification (LastEvent), since the callback the AF
// advertised is served from this same UDSF-backed record.
type AFSession struct {
	Req          QoSRequest `json:"req"`
	PCFAppSessID string     `json:"pcfAppSessionId"`
	Created      time.Time  `json:"created"`
	// LastEvent is the most recent Npcf_PolicyAuthorization_Notify event
	// the PCF delivered for this session (TS 29.514 §4.2.5.2) — the
	// per-flow QoS-readiness the northbound application reads back (GET
	// the session). Nil until the first notification arrives.
	LastEvent *QoSEvent `json:"lastEvent,omitempty"`
}

// QoSEvent is the surfaced outcome of one Npcf_PolicyAuthorization_Notify
// AfEventNotification: the event name (SUCCESSFUL_RESOURCES_ALLOCATION /
// FAILED_RESOURCES_ALLOCATION / …), the affected media components/flows,
// and when it was received. This is what an IMS P-CSCF / MCX server
// reads to gate SIP preconditions on the bearer being ready.
type QoSEvent struct {
	Event    string         `json:"event"`
	Flows    []QoSEventFlow `json:"flows,omitempty"`
	Received time.Time      `json:"received"`
}

// QoSEventFlow is one affected media component and its flow numbers.
type QoSEventFlow struct {
	MedCompN int   `json:"medCompN"`
	FNums    []int `json:"fNums,omitempty"`
}

// Handlers implements the AF trigger endpoints against the PCF client
// and UDSF. No in-memory session state.
type Handlers struct {
	pcf    PCFClient
	st     StateClient
	logger *slog.Logger
}

// New constructs a Handlers.
func New(pcf PCFClient, st StateClient, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{pcf: pcf, st: st, logger: logger}
}

// Router mounts the AF trigger API. Mounted by the app under
// /naf-session/v1.
//
// The "/sessions/{afSessionId}/notify" path is the AF's own
// Npcf_PolicyAuthorization_Notify receiver (TS 29.514 §4.2.5.2): the AF
// advertises THIS URI to the PCF in evSubsc.notifUri (self-served — see
// ascFromRequestWithCallback) so the callback it advertises is one it
// actually serves. "/sessions/{afSessionId}" (GET) surfaces the
// per-flow QoS-readiness the callback recorded.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/sessions", h.CreateSession)
	r.Get("/sessions/{afSessionId}", h.GetSession)
	r.Post("/sessions/{afSessionId}/update", h.UpdateSession)
	r.Post("/sessions/{afSessionId}/delete", h.DeleteSession)
	r.Post("/sessions/{afSessionId}/notify", h.Notify)
	return r
}

// UpdateSession modifies a media flow's QoS: it loads the AF record
// (from UDSF — any replica), drives Npcf_PolicyAuthorization Update
// (TS 29.514 §4.2.3, PATCH), and re-persists the AF-local record.
func (h *Handlers) UpdateSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "afSessionId")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var qr QoSRequest
	if err := json.Unmarshal(body, &qr); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "QoSRequest decode: "+err.Error())
		return
	}
	if err := validateFlows(qr); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}

	recData, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown afSessionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read af-session: "+err.Error())
		return
	}
	var sess AFSession
	if err := json.Unmarshal(recData.Body, &sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode af-session: "+err.Error())
		return
	}

	upd := updateFromRequest(qr)
	if _, err := h.pcf.UpdateAppSession(r.Context(), sess.PCFAppSessID, upd); err != nil {
		if errors.Is(err, client.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "PCF app-session gone")
			return
		}
		h.writeProblem(w, http.StatusBadGateway, causeUpstream, "PCF app-session update: "+err.Error())
		return
	}

	// Fold the new QoS knobs into the stored request for lineage.
	if qr.MediaType != "" {
		sess.Req.MediaType = qr.MediaType
	}
	if qr.MarBwUl != "" {
		sess.Req.MarBwUl = qr.MarBwUl
	}
	if qr.MarBwDl != "" {
		sess.Req.MarBwDl = qr.MarBwDl
	}
	if len(qr.Flows) > 0 {
		sess.Req.Flows = qr.Flows
	}
	if qr.Routing != nil {
		sess.Req.Routing = qr.Routing
	}
	rec, err := json.Marshal(sess)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode af-session: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist af-session: "+err.Error())
		return
	}
	h.logger.Info("af: session updated", "afSessionId", id, "pcfAppSessionId", sess.PCFAppSessID)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(sess)
}

// CreateSession authorizes a media flow: it fans out an
// Npcf_PolicyAuthorization Create (TS 29.514 §4.2.2) to the PCF and
// persists the AF-local record.
func (h *Handlers) CreateSession(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var qr QoSRequest
	if err := json.Unmarshal(body, &qr); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "QoSRequest decode: "+err.Error())
		return
	}
	if qr.NotifURI == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "notifUri is mandatory")
		return
	}
	if err := validateFlows(qr); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}

	// Generate the AF session id FIRST so the event-subscription callback
	// URI the AF advertises to the PCF (evSubsc.notifUri) points at the
	// endpoint this AF serves for exactly this session — self-served,
	// UDSF-backed, so any replica handles the callback (see the design
	// note on ascFromRequestWithCallback).
	id := uuid.NewString()
	callbackURI := ""
	if len(qr.SubscribeEvents) > 0 {
		callbackURI = fmt.Sprintf("%s/naf-session/v1/sessions/%s/notify", apiRoot(r), id)
	}

	asc := ascFromRequestWithCallback(qr, callbackURI)
	pcfID, err := h.pcf.CreateAppSession(r.Context(), asc)
	if err != nil {
		h.writeProblem(w, http.StatusBadGateway, causeUpstream, "PCF app-session create: "+err.Error())
		return
	}

	sess := AFSession{Req: qr, PCFAppSessID: pcfID, Created: time.Now().UTC()}
	rec, err := json.Marshal(sess)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode af-session: "+err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
		Body:        rec,
		ContentType: "application/json",
	}); err != nil {
		// Best-effort rollback of the PCF app-session we just opened.
		_ = h.pcf.DeleteAppSession(r.Context(), pcfID)
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist af-session: "+err.Error())
		return
	}

	h.logger.Info("af: session created",
		"afSessionId", id, "pcfAppSessionId", pcfID, "afAppId", qr.AfAppID)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", fmt.Sprintf("%s/naf-session/v1/sessions/%s", apiRoot(r), id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(sess)
}

// DeleteSession terminates the media flow: it loads the AF record
// (from UDSF — any replica), drives Npcf_PolicyAuthorization Delete
// (TS 29.514 §4.2.4), and drops the record.
func (h *Handlers) DeleteSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "afSessionId")
	if id == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "afSessionId is mandatory")
		return
	}
	recData, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown afSessionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read af-session: "+err.Error())
		return
	}
	var sess AFSession
	if err := json.Unmarshal(recData.Body, &sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode af-session: "+err.Error())
		return
	}

	if err := h.pcf.DeleteAppSession(r.Context(), sess.PCFAppSessID); err != nil {
		h.writeProblem(w, http.StatusBadGateway, causeUpstream, "PCF app-session delete: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, id); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete af-session: "+err.Error())
		return
	}
	h.logger.Info("af: session deleted", "afSessionId", id, "pcfAppSessionId", sess.PCFAppSessID)
	w.WriteHeader(http.StatusNoContent)
}

// GetSession surfaces an AF session's current state — including the
// per-flow QoS-readiness the PCF's last event notification recorded
// (AFSession.LastEvent). The northbound application (the IMS P-CSCF /
// MCX server) reads this to decide whether the dedicated bearer is ready
// (SUCCESSFUL_RESOURCES_ALLOCATION) before releasing SIP preconditions.
func (h *Handlers) GetSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "afSessionId")
	recData, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown afSessionId "+id)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read af-session: "+err.Error())
		return
	}
	var sess AFSession
	if err := json.Unmarshal(recData.Body, &sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode af-session: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(sess)
}

// Notify is the AF's Npcf_PolicyAuthorization_Notify receiver (TS 29.514
// §4.2.5.2): the PCF POSTs an EventsNotification here when a subscribed
// user-plane event occurs. The AF folds the outcome into the
// UDSF-backed session record (LastEvent) so the northbound application
// can read the per-flow QoS-readiness, and answers 204 No Content. Any
// replica serves it — the record is in UDSF, not pod memory.
func (h *Handlers) Notify(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "afSessionId")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var notif pa.EventsNotification
	if err := json.Unmarshal(body, &notif); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "EventsNotification decode: "+err.Error())
		return
	}

	recData, err := h.st.GetRecord(r.Context(), realm, storage, id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			// The session is gone — ack anyway (idempotent, nothing to
			// surface). A 404 would make the PCF retry a dead session.
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "read af-session: "+err.Error())
		return
	}
	var sess AFSession
	if err := json.Unmarshal(recData.Body, &sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "decode af-session: "+err.Error())
		return
	}

	if ev := lastQoSEvent(notif); ev != nil {
		sess.LastEvent = ev
		rec, err := json.Marshal(sess)
		if err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode af-session: "+err.Error())
			return
		}
		if err := h.st.PutRecord(r.Context(), realm, storage, id, state.Record{
			Body:        rec,
			ContentType: "application/json",
		}); err != nil {
			h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist af-session: "+err.Error())
			return
		}
		h.logger.Info("af: QoS event notification recorded",
			"afSessionId", id, "event", ev.Event)
	}

	w.WriteHeader(http.StatusNoContent)
}

// lastQoSEvent projects the final AfEventNotification of an
// EventsNotification onto the surfaced QoSEvent (the AF keeps the most
// recent event per session — SIP-precondition gating cares about the
// latest resource-allocation outcome). Returns nil when the body carries
// no events.
func lastQoSEvent(notif pa.EventsNotification) *QoSEvent {
	if len(notif.EvNotifs) == 0 {
		return nil
	}
	en := notif.EvNotifs[len(notif.EvNotifs)-1]
	ev := &QoSEvent{Event: string(en.Event), Received: time.Now().UTC()}
	if en.Flows != nil {
		for _, fl := range *en.Flows {
			qf := QoSEventFlow{MedCompN: fl.MedCompN}
			if fl.FNums != nil {
				qf.FNums = append(qf.FNums, *fl.FNums...)
			}
			ev.Flows = append(ev.Flows, qf)
		}
	}
	return ev
}

// ascFromRequest maps the northbound QoSRequest to a TS 29.514
// AppSessionContext (§5.6.2.2). No event subscription.
func ascFromRequest(qr QoSRequest) pa.AppSessionContext {
	return ascFromRequestWithCallback(qr, "")
}

// ascFromRequestWithCallback maps the northbound QoSRequest to a
// TS 29.514 AppSessionContext (§5.6.2.2), and — when callbackURI is
// non-empty — subscribes to the requested events via the "evSubsc"
// attribute (§5.6.2.6), advertising callbackURI as the notifUri the PCF
// addresses Npcf_PolicyAuthorization_Notify to (§4.2.5.2).
//
// DESIGN NOTE (self-served callback): QoSRequest.NotifURI is the
// northbound caller's own URI and stays the ASC-level "notifUri" — the
// TS 29.514 §5.6.2.3 attribute the PCF uses to REQUEST deletion of the
// app-session context (§4.2.2.5), a caller-facing concern. The
// user-plane EVENT notifications (§4.2.5.2) are a distinct callback: the
// AF is the NF service consumer of Npcf_PolicyAuthorization_Notify, so
// it generates+serves its OWN callback (callbackURI, a "/notify" path on
// this AF for exactly this session) and advertises that in
// evSubsc.notifUri. This keeps the advertised URI one the AF actually
// serves; the AF records the outcome and the northbound caller reads it
// back via GET (or, if it wants a push, polls the session). Serving the
// caller's raw URI for the standardized §4.2.5.2 callback would make the
// AF advertise an endpoint it does not control and cannot correlate.
func ascFromRequestWithCallback(qr QoSRequest, callbackURI string) pa.AppSessionContext {
	req := &pa.AppSessionContextReqData{NotifUri: common.Uri(qr.NotifURI)}
	if callbackURI != "" && len(qr.SubscribeEvents) > 0 {
		subs := make([]pa.AfEventSubscription, 0, len(qr.SubscribeEvents))
		for _, e := range qr.SubscribeEvents {
			subs = append(subs, pa.AfEventSubscription{Event: pa.AfEvent(e)})
		}
		cb := common.Uri(callbackURI)
		req.EvSubsc = &pa.EventsSubscReqData{Events: subs, NotifUri: &cb}
	}
	if qr.AfAppID != "" {
		req.AfAppId = &qr.AfAppID
	}
	if qr.Supi != "" {
		s := common.Supi(qr.Supi)
		req.Supi = &s
	}
	if qr.Dnn != "" {
		req.Dnn = &qr.Dnn
	}
	if qr.Snssai != nil {
		sn := common.Snssai{Sst: qr.Snssai.Sst}
		if qr.Snssai.Sd != "" {
			sn.Sd = &qr.Snssai.Sd
		}
		req.SliceInfo = &sn
	}
	if mc := mediaComponentFromRequest(qr); mc != nil {
		req.MedComponents = &map[string]pa.MediaComponent{"0": *mc}
	}
	// Mission-critical invocation (TS 29.514 §4.2.2.19 / §4.2.2.20):
	// forwarded verbatim — the PCF owns the prioritization decision.
	if qr.McpttId != "" {
		req.McpttId = &qr.McpttId
	}
	if qr.McVideoId != "" {
		req.McVideoId = &qr.McVideoId
	}
	if qr.McDataId != "" {
		req.McDataId = &qr.McDataId
	}
	if qr.ResPrio != "" {
		rp := pa.ReservPriority(qr.ResPrio)
		req.ResPrio = &rp
	}
	// App-level routing requirement (TS 29.514 §4.2.2.8): only when the
	// routing is NOT SDF-associated — with Flows present the afRoutReq
	// rides the MediaComponent instead (mediaComponentFromRequest), and
	// the media-component level takes precedence anyway.
	if qr.Routing != nil && len(qr.Flows) == 0 {
		req.AfRoutReq = qr.Routing.afRoutReq()
	}
	return pa.AppSessionContext{AscReqData: req}
}

// mediaComponentFromRequest builds the single MediaComponent of a
// QoSRequest (TS 29.514 §5.6.2.8), or nil when the request carries no
// media knobs. When the request has Flows, each becomes one
// MediaSubComponent (fNum sequential from 1, map key = fNum) whose
// fDescs carries the rendered IPFilterRule — the PCF derives one
// dynamic PCC rule per subcomponent from exactly this shape
// (nf/pcf/internal/server/pccrules.go mediaComponentRules). Without
// Flows the component is bandwidth-only, byte-identical to the legacy
// AF wire shape.
func mediaComponentFromRequest(qr QoSRequest) *pa.MediaComponent {
	if qr.MediaType == "" && qr.MarBwUl == "" && qr.MarBwDl == "" && len(qr.Flows) == 0 {
		return nil
	}
	mc := pa.MediaComponent{MedCompN: 1}
	// SDF-associated routing requirement (TS 29.514 §5.6.2.7
	// "afRoutReq" on the MediaComponent): the routing applies to this
	// component's service data flows.
	if qr.Routing != nil && len(qr.Flows) > 0 {
		mc.AfRoutReq = qr.Routing.afRoutReq()
	}
	if qr.MediaType != "" {
		mt := pa.MediaType(qr.MediaType)
		mc.MedType = &mt
	}
	if qr.MarBwUl != "" {
		ul := common.BitRate(qr.MarBwUl)
		mc.MarBwUl = &ul
	}
	if qr.MarBwDl != "" {
		dl := common.BitRate(qr.MarBwDl)
		mc.MarBwDl = &dl
	}
	fs := pa.FlowStatus("ENABLED")
	mc.FStatus = &fs
	if len(qr.Flows) > 0 {
		subs := make(map[string]pa.MediaSubComponent, len(qr.Flows))
		for i, f := range qr.Flows {
			fNum := i + 1
			descs := []string{f.renderDesc()}
			enabled := pa.FlowStatus("ENABLED")
			sub := pa.MediaSubComponent{
				FNum:    fNum,
				FDescs:  &descs,
				FStatus: &enabled,
			}
			if f.MarBwUl != "" {
				ul := common.BitRate(f.MarBwUl)
				sub.MarBwUl = &ul
			}
			if f.MarBwDl != "" {
				dl := common.BitRate(f.MarBwDl)
				sub.MarBwDl = &dl
			}
			subs[strconv.Itoa(fNum)] = sub
		}
		mc.MedSubComps = &subs
	}
	return &mc
}

// validateFlows checks every FlowSpec of a request; the first bad one
// fails the whole request (400) so a half-authorized media component
// never reaches the PCF.
func validateFlows(qr QoSRequest) error {
	for i, f := range qr.Flows {
		if err := f.validate(); err != nil {
			return fmt.Errorf("flows[%d]: %w", i, err)
		}
	}
	if qr.Routing != nil {
		if err := qr.Routing.validate(); err != nil {
			return err
		}
	}
	if qr.ResPrio != "" && !pa.ReservPriority(qr.ResPrio).Valid() {
		return fmt.Errorf("resPrio %q is not a TS 29.514 §5.6.3.4 ReservPriority (PRIO_1..PRIO_16)", qr.ResPrio)
	}
	return nil
}

// updateFromRequest maps the northbound QoSRequest to a TS 29.514
// AppSessionContextUpdateData (§5.6.2.5) — the modifiable media
// component + AF app id.
func updateFromRequest(qr QoSRequest) pa.AppSessionContextUpdateData {
	var upd pa.AppSessionContextUpdateData
	if qr.AfAppID != "" {
		upd.AfAppId = &qr.AfAppID
	}
	if mc := mediaComponentFromRequest(qr); mc != nil {
		upd.MedComponents = &map[string]pa.MediaComponent{"0": *mc}
	}
	return upd
}

func apiRoot(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
