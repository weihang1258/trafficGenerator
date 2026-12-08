package layers

import (
	"context"
	"testing"

	"github.com/trafficgen/trafficgen/internal/core"
)

// 写了 eth 层但没写 MAC 时，L2 MAC 必须有默认值——否则 builder 跳过这
// 6 字节，目的 MAC 全 0，包发不出去（客户端问题 5）。整链完全没有 eth 的
// 协议（ARP/DHCP/SSDP…）自行推导，不在此补，见各协议链用例。
func TestChainDefaultsMissingMACs(t *testing.T) {
	chain := []Layer{
		{Name: "eth", Config: map[string]interface{}{}},
		{Name: "ip", Config: map[string]interface{}{"src": "10.0.0.1", "dst": "20.0.0.1"}},
		{Name: "udp", Config: map[string]interface{}{"dst_port": 53}},
		{Name: "dns", Config: map[string]interface{}{"name": "a.com"}},
	}
	p := NewChainPlannerFromChain("dns", chain)
	spec := core.FlowSpec{SrcIP: "10.0.0.1", DstIP: "20.0.0.1", SrcPort: 12345, DstPort: 53}
	pkts, err := drainPlanner(t, p, spec)
	if err != nil || len(pkts) == 0 {
		t.Fatalf("plan: %v pkts=%d", err, len(pkts))
	}
	for _, pkt := range pkts {
		// 链路径 up 帧：源=DstMAC 槽、目的=SrcMAC 槽（见 chainMACs 注释），
		// 这里只断言默认值都落到了线上。
		if pkt.L2.SrcMAC == "" || pkt.L2.DstMAC == "" {
			t.Fatalf("缺省 MAC 未生效: src=%q dst=%q", pkt.L2.SrcMAC, pkt.L2.DstMAC)
		}
	}
}

// 用户显式写的 eth MAC 必须赢过默认（只写一项时另一项补默认）。
func TestChainExplicitMACWins(t *testing.T) {
	chain := []Layer{
		{Name: "eth", Config: map[string]interface{}{"src_mac": "aa:bb:cc:dd:ee:01"}},
		{Name: "ip", Config: map[string]interface{}{"src": "10.0.0.1", "dst": "20.0.0.1"}},
		{Name: "udp", Config: map[string]interface{}{"dst_port": 53}},
		{Name: "dns", Config: map[string]interface{}{"name": "a.com"}},
	}
	p := NewChainPlannerFromChain("dns", chain)
	spec := core.FlowSpec{SrcIP: "10.0.0.1", DstIP: "20.0.0.1", SrcPort: 12345, DstPort: 53}
	pkts, err := drainPlanner(t, p, spec)
	if err != nil || len(pkts) == 0 {
		t.Fatalf("plan: %v pkts=%d", err, len(pkts))
	}
	seen := map[string]bool{}
	for _, pkt := range pkts {
		seen[pkt.L2.SrcMAC] = true
		seen[pkt.L2.DstMAC] = true
	}
	if !seen["aa:bb:cc:dd:ee:01"] {
		t.Fatalf("显式 src_mac 未生效: %v", seen)
	}
	if !seen[core.DefaultSrcMAC] && !seen[core.DefaultDstMAC] {
		t.Fatalf("缺省的 dst_mac 未补默认: %v", seen)
	}
}

func drainPlanner(t *testing.T, p *ChainPlanner, spec core.FlowSpec) ([]core.PacketConfig, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5e9)
	defer cancel()
	ch, err := p.Plan(ctx, spec)
	if err != nil {
		return nil, err
	}
	var out []core.PacketConfig
	for pkt := range ch {
		out = append(out, pkt)
	}
	return out, nil
}
