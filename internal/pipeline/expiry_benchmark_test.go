package pipeline

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vansail-ip-atlas/internal/intelligence"
)

// Exercises a warm expiry rebuild across many sparse /24s. This fixture is
// synthetic and cannot certify production timing or source coverage.
func BenchmarkSpatialExpiryRebuild(b *testing.B) {
	ctx := context.Background()
	clock := time.Unix(1795705800, 0).UTC()
	advanced := clock.Add(time.Hour)
	deadline := clock.Add(2 * time.Hour)
	var sources []intelligence.StoredSource
	root := b.TempDir()
	store, err := intelligence.NewRecordStore(root, intelligence.DefaultRecordStoreLimits())
	if err != nil {
		b.Fatal(err)
	}
	const blocks = 100_000
	for source := range 2 {
		writer := store.Writer(ctx)
		for n := range blocks {
			if source == 1 && n%32 != 0 {
				continue
			}
			prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{11 + byte(n>>16), byte(n >> 8), byte(n), 0}), 24)
			add := func(row intelligence.NormalizedRecord) {
				if err := writer.Append(row); err != nil {
					b.Fatal(err)
				}
			}
			if source == 0 {
				if n%256 == 0 {
					origin := &intelligence.OriginMapping{Prefix: netip.PrefixFrom(prefix.Addr(), 16), Origins: []uint32{uint32(6000 + n/256)}}
					add(intelligence.NormalizedRecord{Version: 3, Kind: intelligence.RecordOrigins, Origins: origin})
				}
				geo := &intelligence.GeoEvidence{Prefix: prefix, Family: "test-geo", PhysicalCountry: "US", Weight: 100, Current: true}
				add(intelligence.NormalizedRecord{Version: 3, Kind: intelligence.RecordGeo, Geo: geo})
			}
			for _, last := range []byte{1, 93} {
				a := prefix.Addr().As4()
				a[3] = last
				e := &intelligence.Evidence{Address: netip.AddrFrom4(a), Scope: intelligence.Exact, Family: fmt.Sprint("test-risk-", source), Signal: "abuse", Weight: 70, Current: true, SourcePublishedAt: clock}
				add(intelligence.NormalizedRecord{Version: 3, Kind: intelligence.RecordEvidence, Evidence: e})
			}
		}
		parts, err := writer.Finish()
		if err != nil {
			b.Fatal(err)
		}
		expires := deadline
		if source == 1 {
			expires = advanced
		}
		sources = append(sources, intelligence.StoredSource{ID: fmt.Sprint("test-", source), Fingerprint: [32]byte{byte(source + 1)}, ExpiresAt: expires, RecordPartitions: parts})
	}
	file, err := os.Open("../../configs/scoring.yaml")
	if err != nil {
		b.Fatal(err)
	}
	policy, err := intelligence.LoadPolicy(file)
	file.Close()
	if err != nil {
		b.Fatal(err)
	}
	state := intelligence.BuildState{Version: 2, PolicyHash: [32]byte{1}, EvaluatedAt: clock, Sources: sources}
	options := Options{Workspace: root, Mode: "synthetic", Clock: clock.Unix(), ValidUntil: advanced.Unix(), Limits: DefaultLimits()}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		options.Output = filepath.Join(root, "build-private", fmt.Sprint("baseline-", i))
		if _, err := BuildStreamedIntelligence(ctx, options, state, policy); err != nil {
			b.Fatal(err)
		}
		current := state
		current.Sources, current.EvaluatedAt = sources[:1], advanced
		measured := options
		measured.Clock, measured.ValidUntil = advanced.Unix(), deadline.Unix()
		measured.Output = filepath.Join(root, "build-private", fmt.Sprint("expired-", i))
		measured.ObserveStage = func(_ context.Context, stage Stage) func(bool) {
			start := time.Now()
			return func(bool) {
				b.ReportMetric(float64(time.Since(start).Microseconds())/1000, fmt.Sprintf("stage-%d-ms", stage))
			}
		}
		b.StartTimer()
		result, err := BuildStreamedIntelligence(ctx, measured, current, policy)
		b.StopTimer()
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(result.Stats.InputRecords), "public-records")
		b.Logf("release %s manifest %s", result.Pointer.ReleaseID, result.Pointer.ManifestSHA256)
	}
}
