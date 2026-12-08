package layers

import (
	"testing"

	"github.com/trafficgen/trafficgen/internal/core"
)

func tag(id uint16, prio uint8) *core.VLAN { return &core.VLAN{ID: id, Priority: prio} }

// 两个 vlan 层 → QinQ：outer=第一个（S-Tag）、inner=第二个（C-Tag），
// builder 写 0x88A8 + 0x8100 两个 TPID。
func TestChainTwoVLANLayersProduceQinQ(t *testing.T) {
	chain := []Layer{
		{Name: "eth", Config: map[string]interface{}{}}, // 空 eth：走缺省 MAC（问题 5）
		{Name: "vlan", Config: map[string]interface{}{"id": 100, "priority": 1}},
		{Name: "vlan", Config: map[string]interface{}{"id": 200, "priority": 2}},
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
	l2 := pkts[0].L2
	if l2.VLAN == nil || l2.VLAN.ID != 100 || l2.VLAN.Inner == nil || l2.VLAN.Inner.ID != 200 {
		t.Fatalf("QinQ 栈: %+v", l2.VLAN)
	}
	frame, err := (&core.Builder{}).Build(pkts[0])
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	want := []byte{
		0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // dst MAC（链路径缺省，DefaultDstMAC）
		0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // src MAC（DefaultSrcMAC）
		0x88, 0xA8, 0x20, 0x64, // S-TPID + (prio1<<13|100)
		0x81, 0x00, 0x45, 0x00, // C-TPID + 内层 tag（builder 只写外层 priority；内层恒 0）
	}
	for i, b := range want {
		if frame[i] != b {
			t.Fatalf("frame[%d] = %#02x, want %#02x\nframe=% x", i, frame[i], b, frame[:24])
		}
	}
}

// 单个 vlan 层行为不变：只写一个 0x8100 tag。
func TestChainSingleVLANUnchanged(t *testing.T) {
	v := tag(146, 0)
	frame, err := (&core.Builder{}).Build(core.PacketConfig{
		L2: core.L2Config{SrcMAC: "02:00:00:00:00:01", DstMAC: "02:00:00:00:00:02",
			EtherType: core.EtherTypeIPv4, VLAN: v},
		L3: core.L3Config{SrcIP: "10.0.0.1", DstIP: "20.0.0.1", Protocol: 17},
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if frame[12] != 0x81 || frame[13] != 0x00 || frame[14] != 0x00 || frame[15] != 0x92 {
		t.Fatalf("单层 VLAN: % x", frame[12:18])
	}
}

// 第三层 vlan 必须显式拒绝，而不是静默丢弃。
func TestChainThreeVLANLayersRejected(t *testing.T) {
	chain := []Layer{
		{Name: "vlan", Config: map[string]interface{}{"id": 1}},
		{Name: "vlan", Config: map[string]interface{}{"id": 2}},
		{Name: "vlan", Config: map[string]interface{}{"id": 3}},
		{Name: "ip", Config: map[string]interface{}{"src": "10.0.0.1", "dst": "20.0.0.1"}},
		{Name: "udp", Config: map[string]interface{}{"dst_port": 53}},
		{Name: "dns", Config: map[string]interface{}{"name": "a.com"}},
	}
	_, err := DefaultRegistry().CompleteChain(chain)
	if err == nil {
		t.Fatal("三层 vlan 必须被拒绝")
	}
}
