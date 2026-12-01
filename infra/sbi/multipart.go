// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package sbi provides the 3GPP SBI multipart/related binding
// (TS 29.500 §5.4): a JSON "root" part plus binary body parts
// (N1 NAS, N2 NGAP, PFCP) cross-referenced from the JSON via
// Content-ID (RefToBinaryData, TS 29.571 §5.4.4.14). The vendor
// content subtypes are per TS 29.502 §6.1.2.4 and TS 29.518
// §6.1.2.4: application/vnd.3gpp.5gnas and application/vnd.3gpp.ngap.
package sbi

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
)

// Vendor-specific binary content types (TS 29.502 §6.1.2.4).
const (
	ContentType5GNAS = "application/vnd.3gpp.5gnas"
	ContentTypeNGAP  = "application/vnd.3gpp.ngap"
)

// BinaryPart is one binary body part of a multipart/related message.
type BinaryPart struct {
	// ContentID is the Content-ID header value the JSON part's
	// RefToBinaryData points at.
	ContentID string
	// ContentType is the vendor subtype, e.g. ContentType5GNAS.
	ContentType string
	Body        []byte
}

// BuildRelated assembles a multipart/related body: the JSON root
// part first, then each binary part with its Content-ID. Returns
// the full Content-Type header value (with boundary and root type)
// and the encoded body.
func BuildRelated(jsonBody []byte, parts []BinaryPart) (contentType string, body []byte, err error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	jh := textproto.MIMEHeader{}
	jh.Set("Content-Type", "application/json")
	jw, err := w.CreatePart(jh)
	if err != nil {
		return "", nil, fmt.Errorf("sbi: create json part: %w", err)
	}
	if _, err := jw.Write(jsonBody); err != nil {
		return "", nil, fmt.Errorf("sbi: write json part: %w", err)
	}

	for _, p := range parts {
		bh := textproto.MIMEHeader{}
		bh.Set("Content-Type", p.ContentType)
		bh.Set("Content-Id", p.ContentID)
		bw, err := w.CreatePart(bh)
		if err != nil {
			return "", nil, fmt.Errorf("sbi: create part %s: %w", p.ContentID, err)
		}
		if _, err := bw.Write(p.Body); err != nil {
			return "", nil, fmt.Errorf("sbi: write part %s: %w", p.ContentID, err)
		}
	}
	if err := w.Close(); err != nil {
		return "", nil, fmt.Errorf("sbi: close multipart: %w", err)
	}

	ct := fmt.Sprintf(`multipart/related; boundary=%s; type="application/json"`, w.Boundary())
	return ct, buf.Bytes(), nil
}

// Related is a parsed multipart/related message.
type Related struct {
	// JSON is the root application/json part.
	JSON []byte
	// Binary maps Content-ID -> body for every binary part.
	Binary map[string][]byte
}

// ParseRelated decodes a multipart/related body. contentType is the
// full Content-Type header value. A plain application/json content
// type is accepted too (no binary parts) so callers can handle both
// encodings of the same operation with one path.
func ParseRelated(contentType string, r io.Reader) (*Related, error) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, fmt.Errorf("sbi: parse content type: %w", err)
	}
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		raw, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("sbi: read json body: %w", err)
		}
		return &Related{JSON: raw, Binary: map[string][]byte{}}, nil
	}
	if mediaType != "multipart/related" {
		return nil, fmt.Errorf("sbi: unsupported content type %q", mediaType)
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, fmt.Errorf("sbi: multipart/related without boundary")
	}

	out := &Related{Binary: map[string][]byte{}}
	mr := multipart.NewReader(r, boundary)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("sbi: next part: %w", err)
		}
		body, err := io.ReadAll(part)
		if err != nil {
			return nil, fmt.Errorf("sbi: read part: %w", err)
		}
		pct, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if out.JSON == nil && (pct == "application/json" || strings.HasSuffix(pct, "+json")) {
			out.JSON = body
			continue
		}
		id := strings.Trim(part.Header.Get("Content-Id"), "<>")
		if id == "" {
			id = fmt.Sprintf("part%d", len(out.Binary)+1)
		}
		out.Binary[id] = body
	}
	if out.JSON == nil {
		return nil, fmt.Errorf("sbi: multipart/related without a JSON root part")
	}
	return out, nil
}
