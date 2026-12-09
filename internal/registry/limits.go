package registry

import "github.com/tgrecojr/whalewatch/internal/envconf"

// Limits bound what a pull may fetch. A zero field takes its default.
type Limits struct {
	MaxLayers                    int
	MaxLayerBytes, MaxImageBytes int64
	Concurrency                  int
}

const (
	defaultMaxLayers     = 256
	defaultMaxLayerBytes = 5 << 30
	defaultMaxImageBytes = 20 << 30
	defaultConcurrency   = 4

	maxManifestBytes = 4 << 20
	maxConfigBytes   = 1 << 20
)

func (l Limits) withDefaults() Limits {
	if l.MaxLayers <= 0 {
		l.MaxLayers = defaultMaxLayers
	}
	if l.MaxLayerBytes <= 0 {
		l.MaxLayerBytes = defaultMaxLayerBytes
	}
	if l.MaxImageBytes <= 0 {
		l.MaxImageBytes = defaultMaxImageBytes
	}
	if l.Concurrency <= 0 {
		l.Concurrency = defaultConcurrency
	}
	return l
}

// ReadLimits reads the limits from the environment; a value that is not a
// positive whole number is recorded as a problem on r.
//
// @spec REG-CFG-013, REG-PULL-015
func ReadLimits(r *envconf.Reader) Limits {
	return Limits{
		MaxLayers:     r.Positive("WHALEWATCH_REGISTRY_MAX_LAYERS", defaultMaxLayers),
		MaxLayerBytes: int64(r.Positive("WHALEWATCH_REGISTRY_MAX_LAYER_BYTES", defaultMaxLayerBytes)),
		MaxImageBytes: int64(r.Positive("WHALEWATCH_REGISTRY_MAX_IMAGE_BYTES", defaultMaxImageBytes)),
		Concurrency:   r.Positive("WHALEWATCH_REGISTRY_PULL_CONCURRENCY", defaultConcurrency),
	}
}
