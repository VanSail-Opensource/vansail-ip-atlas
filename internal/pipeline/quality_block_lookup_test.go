package pipeline

import (
	"net/netip"
	"reflect"
	"testing"

	"vansail-ip-atlas/internal/intelligence"
)

func TestQualityBlockLookupKeepsNarrowAndExactFactBoundaries(t *testing.T) {
	state, policy, _, _, _ := intelligenceFixture(t)
	clock := state.EvaluatedAt
	base := netip.MustParsePrefix("11.5.6.0/24")
	narrow := netip.MustParsePrefix("11.5.6.128/25")
	for _, refinement := range []string{"none", "prefix-risk", "origin", "coverage"} {
		t.Run(refinement, func(t *testing.T) {
			exact := intelligence.Evidence{Family: "exact", Signal: "abuse", Scope: intelligence.Exact, Address: netip.MustParseAddr("11.5.6.1"), SourcePublishedAt: clock, Weight: 80, Current: true}
			evidence := []intelligence.Evidence{exact}
			origins := []intelligence.OriginMapping{{Prefix: base, Origins: []uint32{13335}}}
			var coverage []intelligence.Coverage
			switch refinement {
			case "prefix-risk":
				evidence = append(evidence, intelligence.Evidence{Family: "prefix", Signal: "abuse", Scope: intelligence.ExplicitPrefix, Prefix: narrow, SourcePublishedAt: clock, Weight: 90, Current: true})
			case "origin":
				origins = append(origins, intelligence.OriginMapping{Prefix: narrow, Origins: []uint32{15169}})
			case "coverage":
				coverage = append(coverage, intelligence.Coverage{Family: "assessed", Layer: intelligence.Exact, Prefix: narrow, PublishedAt: clock, Current: true, Complete: true})
			}
			engine, err := intelligence.NewEngine(policy, evidence, coverage, origins, clock)
			if err != nil {
				t.Fatal(err)
			}
			engine.UseASNContexts(map[uint32]intelligence.ASNContext{15169: {Present: true, Risk: 0.6, Contribution: 0.08, Support: 3}})
			var lookup qualityBlockLookup
			lookup.observeBoundary(base)
			if refinement != "none" {
				// The ordinary pipeline accepts the equivalent mapped form.
				lookup.observeBoundary(netip.MustParsePrefix("::ffff:11.5.6.128/121"))
			}
			lookupValue := func(prefix string, exact bool) qualityValue {
				p := netip.MustParsePrefix(prefix)
				got, err := lookup.lookup(engine, p, exact)
				want, wantErr := engine.Lookup(p.Addr())
				if err != nil || wantErr != nil || !reflect.DeepEqual(got, qualityData(want)) {
					t.Fatalf("%s did not match ordinary lookup: %+v / %+v (%v, %v)", p, got, want, err, wantErr)
				}
				return qualityValueOf(got)
			}
			before := lookupValue("11.5.6.4/30", false)
			exactValue := lookupValue("11.5.6.1/32", true)
			after := lookupValue("11.5.6.128/25", false)
			if exactValue == before || (before == after) != (refinement == "none") {
				t.Fatal("fixture did not exercise the intended boundary")
			}
			if (lookup.value != nil) != (refinement == "none") {
				t.Fatal("mixed block entered the non-exact reuse path")
			}
		})
	}
}
