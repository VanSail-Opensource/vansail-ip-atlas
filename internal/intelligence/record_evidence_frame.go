package intelligence

import (
	"bytes"
	"math"
	"net/netip"
	"strconv"
	"time"
)

// decodeWriterExactEvidence handles the ordinary writer shape for exact
// evidence without allocating the general JSON decoder's intermediate state.
// Any other shape uses the complete strict decoder. Neither this recognition
// nor decoding authenticates a publication clock or admits an observation.
func decodeWriterExactEvidence(data []byte) (*Evidence, bool) {
	r := writerFrameReader{remaining: data}
	if !r.take(`{"Version":3,"Kind":1,"Evidence":{"Family":`) {
		return nil, false
	}
	var v Evidence
	v.Family = r.plainString()
	r.take(`,"Signal":`)
	v.Signal = Signal(r.plainString())
	r.take(`,"Scope":0,"Address":`)
	address, err := netip.ParseAddr(r.plainString())
	if err != nil || address.Zone() != "" || !r.take(`,"Prefix":"","ASN":0,"SourcePublishedAt":`) {
		return nil, false
	}
	v.Address = address
	v.SourcePublishedAt = r.utcSecond()
	r.take(`,"ItemPublishedAt":`)
	v.ItemPublishedAt = r.utcSecond()
	r.take(`,"Weight":`)
	v.Weight = r.number()
	switch string(r.remaining) {
	case `,"Current":true,"SubscriptionLiteral":false}}`:
		v.Current = true
	case `,"Current":true,"SubscriptionLiteral":true}}`:
		v.Current, v.SubscriptionLiteral = true, true
	default:
		return nil, false
	}
	return &v, true
}

// Encode the common exact evidence as the default RecordWriter would. Field
// order, escaping, time precision and number spelling are part of this proof.
// Anything outside the simple shape uses encoding/json.
func appendWriterExactEvidence(dst []byte, record NormalizedRecord) ([]byte, bool) {
	v := record.Evidence
	if record.Version != 3 || record.Kind != RecordEvidence || v == nil || v.Scope != Exact || !v.Address.IsValid() || v.Address.Zone() != "" || v.Prefix.IsValid() || v.ASN != 0 {
		return dst, false
	}
	simple := func(s string, limit int) bool {
		if len(s) > limit {
			return false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
				return false
			}
		}
		return true
	}
	utc := func(t time.Time) bool { return t.Location() == time.UTC && t.Year() >= 0 && t.Year() <= 9999 }
	weight := math.Abs(v.Weight)
	if !simple(v.Family, 256) || !simple(string(v.Signal), 64) || !utc(v.SourcePublishedAt) || !utc(v.ItemPublishedAt) ||
		!finite(v.Weight) || weight != 0 && (weight < 1e-6 || weight >= 1e21) {
		return dst, false
	}
	dst = append(dst, `{"Version":3,"Kind":1,"Evidence":{"Family":"`...)
	dst = append(dst, v.Family...)
	dst = append(dst, `","Signal":"`...)
	dst = append(dst, v.Signal...)
	dst = append(dst, `","Scope":0,"Address":"`...)
	dst = v.Address.AppendTo(dst)
	dst = append(dst, `","Prefix":"","ASN":0,"SourcePublishedAt":"`...)
	dst = v.SourcePublishedAt.AppendFormat(dst, time.RFC3339Nano)
	dst = append(dst, `","ItemPublishedAt":"`...)
	dst = v.ItemPublishedAt.AppendFormat(dst, time.RFC3339Nano)
	dst = append(dst, `","Weight":`...)
	dst = strconv.AppendFloat(dst, v.Weight, 'f', -1, 64)
	dst = append(dst, `,"Current":`...)
	dst = strconv.AppendBool(dst, v.Current)
	dst = append(dst, `,"SubscriptionLiteral":`...)
	dst = strconv.AppendBool(dst, v.SubscriptionLiteral)
	return append(dst, '}', '}'), true
}

func canonicalWriterExactEvidence(data []byte, record NormalizedRecord) bool {
	if record.Evidence == nil {
		return false
	}
	var scratch [768]byte
	canonical, ok := appendWriterExactEvidence(scratch[:0], record)
	return ok && bytes.Equal(data, canonical)
}
