package pipeline

import (
	"math"
	"strconv"

	"vansail-ip-atlas/internal/via3"
)

// These scalar-heavy bodies account for most of a risk rebuild's run records.
// Append the exact existing encoding/json bytes directly, with the same field
// order, nulls and float spellings. Readers and all logical byte bounds remain
// unchanged. Protocol parity is checked against the generic encoder in tests.
func appendRunQuality(out []byte, q *via3.QualityData) ([]byte, error) {
	out = appendRunScore(append(out, `{"Score":`...), q.Score)
	out = appendRunUint(append(out, `,"Confidence":`...), q.Confidence)
	out = strconv.AppendUint(append(out, `,"Reasons":`...), uint64(q.Reasons), 10)
	var err error
	for i, name := range [...]string{`,"Exact":`, `,"Prefix":`, `,"ASN":`, `,"Neighbors":`} {
		out, err = appendRunFloat(append(out, name...), [...]*float64{q.Exact, q.Prefix, q.ASN, q.Neighbors}[i])
		if err != nil {
			return nil, err
		}
	}
	out = append(out, `,"Assessed":[`...)
	for i, b := range q.Assessed {
		if i > 0 {
			out = append(out, ',')
		}
		out = strconv.AppendBool(out, b)
	}
	out = strconv.AppendBool(append(out, `],"CoverageComplete":`...), q.CoverageComplete)
	return append(out, '}'), nil
}

func appendIPv4RunProfile(out []byte, p *via3.ProfileData) ([]byte, error) {
	out = append(out, `{"Cells":`...)
	if p.Cells == nil {
		out = append(out, "null"...)
	} else {
		out = append(out, '[')
		for i, c := range p.Cells {
			if !c.Address.Is4() {
				// Keep the ordinary encoder outside the canonical IPv4 path.
				return nil, nil
			}
			if i > 0 {
				out = append(out, ',')
			}
			out = c.Address.AppendTo(append(out, `{"Address":"`...))
			out = appendRunUint(append(out, `","Usage":`...), c.Usage)
			out = appendRunUint(append(out, `,"Assignment":`...), c.Assignment)
			out = appendRunBool(append(out, `,"Anycast":`...), c.Anycast)
			out = appendRunBool(append(out, `,"DirectedBroadcast":`...), c.DirectedBroadcast)
			out = appendRunScore(append(out, `,"Score":`...), c.Score)
			out = appendRunUint(append(out, `,"Confidence":`...), c.Confidence)
			out = strconv.AppendUint(append(out, `,"Reasons":`...), uint64(c.Reasons), 10)
			var err error
			out, err = appendRunFloat(append(out, `,"ExactRisk":`...), c.ExactRisk)
			if err != nil {
				return nil, err
			}
			out = strconv.AppendBool(append(out, `,"AttachNetwork":`...), c.AttachNetwork)
			out = strconv.AppendBool(append(out, `,"CoverageComplete":`...), c.CoverageComplete)
			out = append(out, '}')
		}
		out = append(out, ']')
	}
	out = strconv.AppendUint(append(out, `,"DominantASN":`...), uint64(p.DominantASN), 10)
	return append(out, '}'), nil
}

func appendRunUint(out []byte, v uint8) []byte { return strconv.AppendUint(out, uint64(v), 10) }

func appendRunScore(out []byte, v *uint8) []byte {
	if v == nil {
		return append(out, "null"...)
	}
	return appendRunUint(out, *v)
}

func appendRunBool(out []byte, v *bool) []byte {
	if v == nil {
		return append(out, "null"...)
	}
	return strconv.AppendBool(out, *v)
}

func appendRunFloat(out []byte, ptr *float64) ([]byte, error) {
	if ptr == nil {
		return append(out, "null"...), nil
	}
	v := *ptr
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil, errCompactRunFrame
	}
	abs := math.Abs(v)
	if abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		out = strconv.AppendFloat(out, v, 'e', -1, 64)
		// Match encoding/json's unpadded single-digit negative exponent.
		if n := len(out); n >= 4 && out[n-4] == 'e' && out[n-3] == '-' && out[n-2] == '0' {
			out[n-2] = out[n-1]
			out = out[:n-1]
		}
		return out, nil
	}
	return strconv.AppendFloat(out, v, 'f', -1, 64), nil
}
