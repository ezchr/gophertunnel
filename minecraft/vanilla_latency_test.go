package minecraft

import (
	"testing"

	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

// TestNetworkStackLatencyResponse checks that the dialer answers a NetworkStackLatency request the
// way a real 1.26.x client does: it echoes the received timestamp multiplied by 1,000,000, and only
// when the request asks for a response.
func TestNetworkStackLatencyResponse(t *testing.T) {
	const ts int64 = 1_700_000_123

	resp, need := networkStackLatencyResponse(&packet.NetworkStackLatency{Timestamp: ts, NeedsResponse: true})
	if !need {
		t.Fatalf("no response produced for a NeedsResponse request")
	}
	if resp.Timestamp != ts*1_000_000 {
		t.Errorf("response timestamp = %d, want %d (received x1,000,000)", resp.Timestamp, ts*1_000_000)
	}
	if resp.NeedsResponse {
		t.Errorf("response has NeedsResponse set; the answer must not ask for another answer")
	}

	if _, need := networkStackLatencyResponse(&packet.NetworkStackLatency{Timestamp: ts, NeedsResponse: false}); need {
		t.Errorf("produced a response for a request that did not need one")
	}
}
