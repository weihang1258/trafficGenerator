package sctp

import (
	"testing"

	"github.com/trafficgen/trafficgen/internal/core"
)

func boolPtr(b bool) *bool { return &b }

// handshake=true（缺省）保持 4 次握手；handshake=false 直接从 DATA 开始。
func TestPlannerHandshakeToggle(t *testing.T) {
	cases := []struct {
		name     string
		hs       *bool
		wantInit bool
	}{
		{"default", nil, true},
		{"explicit true", boolPtr(true), true},
		{"explicit false", boolPtr(false), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := core.FlowSpec{
				SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1000, DstPort: 2000,
				SCTP: &core.SCTPConfig{
					Handshake: tc.hs,
					Chunks:    []core.SCTPChunk{{Data: []byte("hello")}},
				},
			}
			pkts, err := mustPlanErr(t, &Planner{}, spec)
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			sawINIT := false
			var types []byte
			for _, pkt := range pkts {
				if len(pkt.Payload) == 0 {
					continue
				}
				types = append(types, pkt.Payload[0])
				if pkt.Payload[0] == ChunkINIT {
					sawINIT = true
				}
			}
			if sawINIT != tc.wantInit {
				t.Fatalf("INIT 出现=%v, want %v (chunks=%v)", sawINIT, tc.wantInit, types)
			}
			if !tc.wantInit {
				// 无握手：第一包必须是 DATA。
				if types[0] != ChunkDATA {
					t.Fatalf("handshake=false 时首包应为 DATA，实际 chunk type=%d (chunks=%v)", types[0], types)
				}
				for _, ty := range types {
					if ty == ChunkINIT || ty == ChunkCOOKIEEcho || ty == ChunkCOOKIEAck {
						t.Fatalf("handshake=false 仍有握手掌: %v", types)
					}
				}
			}
		})
	}
}
