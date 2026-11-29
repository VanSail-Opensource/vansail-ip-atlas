package pipeline

import (
	"net/netip"

	"vansail-ip-atlas/internal/intelligence"
	"vansail-ip-atlas/internal/via3"
)

// A non-exact address in an IPv4 block with no finer origin, prefix evidence
// or coverage boundary has the same current-clock quality as any other
// non-exact address in that block. In particular, a non-exact address omits
// no positive cell from the block's leave-one-out sum. Preserve the region
// visitor and output rows, but compute this common answer once per block.
type qualityBlockLookup struct {
	fine  map[netip.Prefix]struct{}
	block netip.Prefix
	value *via3.QualityData
}

func (b *qualityBlockLookup) observeBoundary(prefix netip.Prefix) {
	bits := prefix.Bits()
	address := prefix.Addr()
	if address.Is4In6() {
		bits -= 96
		address = address.Unmap()
	}
	if !address.Is4() || bits <= 24 {
		return
	}
	if b.fine == nil {
		b.fine = make(map[netip.Prefix]struct{})
	}
	b.fine[netip.PrefixFrom(address, 24).Masked()] = struct{}{}
}

func (b *qualityBlockLookup) lookup(engine *intelligence.Engine, prefix netip.Prefix, exact bool) (*via3.QualityData, error) {
	if !exact && prefix.Addr().Is4() && prefix.Bits() >= 24 {
		block := netip.PrefixFrom(prefix.Addr(), 24).Masked()
		if _, varying := b.fine[block]; !varying {
			if block == b.block && b.value != nil {
				return b.value, nil
			}
			result, err := engine.Lookup(prefix.Addr())
			if err != nil {
				return nil, err
			}
			b.block, b.value = block, qualityData(result)
			return b.value, nil
		}
	}
	result, err := engine.Lookup(prefix.Addr())
	if err != nil {
		return nil, err
	}
	return qualityData(result), nil
}
