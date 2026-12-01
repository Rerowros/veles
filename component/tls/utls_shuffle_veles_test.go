package tls

import (
	"math"
	"net"
	"testing"

	utls "github.com/metacubex/utls"
)

func TestShuffleChromeTLSExtensionsUniformNoBias(t *testing.T) {
	// 1 fixed GREASE + 2 movable extensions: upstream skip-swap produces 4:2 (66.7%/33.3%),
	// uniform Fisher-Yates must produce ~50%/50%.
	const trials = 12000
	firstA := 0
	for i := 0; i < trials; i++ {
		a := &utls.SNIExtension{}
		b := &utls.ALPNExtension{}
		g := &utls.UtlsGREASEExtension{}
		exts := shuffleChromeTLSExtensionsUniform([]utls.TLSExtension{g, a, b})
		if exts[0] != g {
			t.Fatalf("GREASE moved from index 0")
		}
		if exts[1] == a {
			firstA++
		}
	}
	rate := float64(firstA) / trials
	if math.Abs(rate-0.5) > 0.03 {
		t.Fatalf("biased shuffle detected: P(a at pos 1) = %.4f, want ~0.50", rate)
	}
}

func TestChrome155AndUpstreamChromeUniformAndEdgeExcluded(t *testing.T) {
	if isUpstreamBiasedShuffleProfile(utls.HelloEdge_106) {
		t.Fatal("HelloEdge_106 must not be shuffled (upstream preset is fixed-order)")
	}
	if !isUpstreamBiasedShuffleProfile(utls.HelloChrome_133) {
		t.Fatal("HelloChrome_133 must be uniformly re-shuffled")
	}

	// Verify GREASE stays at start and end of Chrome 155 and SNI moves uniformly across movable slots.
	const trials = 6000
	sniAtSlot1 := 0
	for i := 0; i < trials; i++ {
		spec := chrome155Spec()
		if _, ok := spec.Extensions[0].(*utls.UtlsGREASEExtension); !ok {
			t.Fatal("chrome155Spec: index 0 is not GREASE")
		}
		if _, ok := spec.Extensions[len(spec.Extensions)-1].(*utls.UtlsGREASEExtension); !ok {
			t.Fatal("chrome155Spec: last index is not GREASE")
		}
		if _, ok := spec.Extensions[1].(*utls.SNIExtension); ok {
			sniAtSlot1++
		}
	}
	// 17 movable extensions => expected 1/17 ≈ 0.0588; upstream bias would be ~2/18 ≈ 0.111.
	rate := float64(sniAtSlot1) / trials
	if rate > 0.08 {
		t.Fatalf("chrome155 SNI fixed-point rate = %.4f, expected ~0.0588 (1/17)", rate)
	}

	// Smoke-test uClient for HelloChrome155 and HelloChrome_133.
	for _, id := range []UClientHelloID{HelloChrome155, utls.HelloChrome_133} {
		c1, c2 := net.Pipe()
		uc := uClient(c1, &utls.Config{ServerName: "example.com"}, id)
		if err := uc.BuildHandshakeState(); err != nil {
			_ = c1.Close()
			_ = c2.Close()
			t.Fatalf("uClient(%s).BuildHandshakeState: %v", id.Str(), err)
		}
		_ = c1.Close()
		_ = c2.Close()
	}
}
