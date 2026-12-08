package mcp

import (
	"context"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/trafficgen/trafficgen/internal/core"
	"github.com/trafficgen/trafficgen/internal/core/layers"
)

// TestMCPSurfaceProtocolCountAgreement（客户端审查 2026-10-13 问题3 后续）：
// instructions 曾写 125、工具描述写 123，三处硬编码 + 一个测试钉死数字，
// 加协议时必须记得同步改四处——必然漂移。
//
// 现在 instructions 的数字来自 engine 注册表（运行期计算），工具描述不再
// 声称任何数字。本测试守住这两条不变量，而不是某个具体数字：
//  1. instructions 里的 N 必须等于 ListProtocols() − udp（与 rest
//     GetProtocols 的暴露口径一致）；
//  2. 工具描述里不得再出现 "<digits> protocols supported" 这类硬编码声称
//     （否则又会和注册表分叉）。
func TestMCPSurfaceProtocolCountAgreement(t *testing.T) {
	// 一个装了 3 个协议的引擎：tcp/http 计入，udp 按口径剔除 → 2。
	e := newEngineWithProtocols(t, "tcp", "http", "udp")

	got := serverInstructions(e)
	re := regexp.MustCompile(`for (\d+) protocols\.`)
	m := re.FindStringSubmatch(got)
	if m == nil {
		t.Fatalf("instructions missing protocol count: %.80s", got)
	}
	if m[1] != "2" {
		t.Errorf("instructions says %s protocols, want 2 (ListProtocols − udp)", m[1])
	}

	// 加一个协议后数字必须自己跟上去——这是本测试的核心价值。
	e.RegisterPlanner(&stubNamedPlanner{name: "dns"})
	got2 := serverInstructions(e)
	m2 := re.FindStringSubmatch(got2)
	if m2 == nil {
		t.Fatalf("instructions missing protocol count after adding dns: %.80s", got2)
	}
	if m2[1] != "3" {
		t.Errorf("after registering dns instructions says %s protocols, want 3 "+
			"(count is not derived from the live registry)", m2[1])
	}

	// 工具描述不得再硬编码数字。
	hardcoded := regexp.MustCompile(`\d+ protocols supported`)
	for _, typ := range []reflect.Type{
		reflect.TypeOf(generateTrafficInput{}),
		reflect.TypeOf(manageStrategiesInput{}),
	} {
		f, ok := typ.FieldByName("Protocol")
		if !ok {
			t.Fatalf("%s has no Protocol field", typ.Name())
		}
		if tag := f.Tag.Get("jsonschema"); hardcoded.MatchString(tag) {
			t.Errorf("%s.Protocol tag hardcodes a protocol count (%q) — it will drift from the registry; "+
				"point at flowb_query_layers instead", typ.Name(), tag)
		}
	}
}

// stubNamedPlanner is a no-op planner that only contributes a Name (enough for
// engine.ListProtocols).
type stubNamedPlanner struct{ name string }

func (p *stubNamedPlanner) Name() string                 { return p.name }
func (p *stubNamedPlanner) Validate(core.FlowSpec) error { return nil }
func (p *stubNamedPlanner) Plan(context.Context, core.FlowSpec) (<-chan core.PacketConfig, error) {
	ch := make(chan core.PacketConfig)
	close(ch)
	return ch, nil
}

// newEngineWithProtocols builds a bare engine (not started — ListProtocols
// only reads the registration map) with the given planner names registered.
func newEngineWithProtocols(t *testing.T, names ...string) *core.Engine {
	t.Helper()
	e := core.NewEngine(core.EngineConfig{
		ConfigWorkers: 1, PacketWorkers: 1, OutputWorkers: 1,
		BufferSize: 256, QueueSize: 64,
	})
	for _, n := range names {
		e.RegisterPlanner(&stubNamedPlanner{name: n})
	}
	return e
}

// 客户端 9 条清单里"描述没说清"的几条（2026-12-08 复测问题 3/4/6/7/8）：
// 描述是唯一能纠正模型行为的东西，必须逐条钉住关键字，否则改动一两句
// 就会把解释又丢掉。这里断言的是"描述里有没有这层意思"，不是措辞。
func TestClientFacingDescriptionsCoverKnownTraps(t *testing.T) {
	// 问题 3：batch 载荷必须有 classes 键，直接传列表被拒。
	batchTag, _ := reflect.TypeOf(manageTasksInput{}).FieldByName("Batch")
	if !strings.Contains(batchTag.Tag.Get("jsonschema"), "classes") {
		t.Errorf("Batch 描述没点明 classes 键（客户端问题 3）")
	}

	// 问题 4：list_packets 的 flow_id 必填。
	if !strings.Contains(pcapToolDescription, "flow_id is REQUIRED") {
		t.Errorf("pcap 描述没点明 list_packets 需要 flow_id（客户端问题 4）")
	}

	// 问题 6/8：QinQ 写法（两个 vlan 层、外层 S-Tag）与 sctp handshake。
	// 这些规则不在任何单层的字段表里，只能写在 query_layers 描述。
	desc := queryLayersDescription()
	// "vlan adds its eth automatically" 曾是错的（真机复测：只写 vlan 报
	// eth must be in the outermost run），所以这里同时钉住反例不存在。
	for _, want := range []string{"QinQ", "0x88A8", "third vlan layer is rejected", "handshake",
		"{eth:{}},{vlan:{id:100}}"} {
		if !strings.Contains(desc, want) {
			t.Errorf("query_layers 描述缺 %q（客户端问题 6/8）", want)
		}
	}

	if strings.Contains(desc, "automatically when omitted") {
		t.Errorf("query_layers 描述仍在说 vlan 会自动补 eth——真机复测证明不会")
	}

	// 问题 7：VLAN 不参与分桶。
	if !strings.Contains(pcapToolDescription, "do NOT split flows") {
		t.Errorf("pcap 描述没说明 VLAN 不参与 flow 分桶（客户端问题 7）")
	}
}

// query_layers(action=schema) 的字段说明：registry 里 1554 个字段只写了 69 条
// Description，客户端复测直接看到 eth/vlan/sctp 的字段说明是空串（问题 ③⑥）。
// 短期用 layerFieldNotes 覆盖最常踩坑的几个字段，这里锁住它们不许退回空串。
func TestLayerSchemaFieldsCarryNotes(t *testing.T) {
	reg := layers.DefaultRegistry()
	want := map[string][]string{
		"eth":  {"src_mac", "dst_mac"},
		"vlan": {"id", "priority"},
		"sctp": {"handshake", "abort", "chunks"},
	}
	for layer, fields := range want {
		s, ok := reg.Get(layer)
		if !ok {
			t.Fatalf("layer %q not registered", layer)
		}
		v := buildLayerSchemaView(s)
		for _, f := range fields {
			if strings.TrimSpace(v.Fields[f].Description) == "" {
				t.Errorf("%s.%s 的 description 是空的（客户端复测问题 ③⑥）", layer, f)
			}
		}
	}
	// 补充表不得覆盖 registry 自己写的说明。
	if s, ok := reg.Get("tcp"); ok {
		v := buildLayerSchemaView(s)
		for name, f := range s.Fields {
			if f.Description != "" && v.Fields[name].Description != f.Description {
				t.Errorf("tcp.%s 的 registry 说明被补充表覆盖了", name)
			}
		}
	}
}

// 问题 ②：只给 asset_id 调 list_packets 时，报错必须告诉调用方两条出路，
// 而不是干巴巴一句 flow_id is required。
func TestListPacketsErrorNamesAlternatives(t *testing.T) {

	err := validateFlowScopedInput(managePcapsInput{Action: "list_packets", ID: "a"})
	if err == nil {
		t.Fatal("缺少 flow_id 必须报错")
	}
	msg := err.Error()
	for _, want := range []string{"list_flows", "list_packets_by_asset"} {
		if !strings.Contains(msg, want) {
			t.Errorf("报错没给出出路 %q: %s", want, msg)
		}
	}
}

// schema 必须是「一份通用结构 + 按需查」，不能退化成每协议一份说明：
// 1086 个字段名里 946 个只属于单个协议，逐字段写说明是 100 KB 级开销。
// 这条测试锁住三个不变量：共享字段名有说明、协议层指向 examples、
// 每层视图里不出现按协议展开的长段说明。
func TestSchemaStaysOneSharedStructure(t *testing.T) {
	reg := layers.DefaultRegistry()
	// 1) 跨协议共享的字段名必须有说明（一份表覆盖所有层）。
	// 只钉「跨层同型同义」的名字；sessions/wire_fault/handshake 这类按层分叉的
	// 归层专属说明，由 TestSharedNotesOnlyForTypeStableFields 管。
	shared := []string{"dst_port", "src_port", "file_source", "profile", "username", "role"}
	for _, name := range shared {
		if strings.TrimSpace(commonFieldNotes[name]) == "" {
			t.Errorf("共享字段 %q 没有说明（一份说明应覆盖所有层）", name)
		}
	}
	// 2) 每个终结层都指向 examples，而不是自带一份字段说明。
	for _, name := range reg.List() {
		s, ok := reg.Get(name)
		if !ok || s.Category != layers.CategoryTerminal {
			continue
		}
		v := buildLayerSchemaView(s)
		found := false
		for _, h := range v.FieldHints {
			if strings.Contains(h, "action=examples&protocol="+name) {
				found = true
			}
		}
		if !found {
			t.Errorf("层 %q 的 field_hints 没指向 examples", name)
		}
		if v.Section == "" {
			t.Errorf("层 %q 缺 section（模型不知道它能放在链的哪一段）", name)
		}
	}
	// 3) 常见网络层/传输层的字段说明覆盖率不得下滑。
	for _, name := range []string{"eth", "vlan", "ip", "tcp", "udp", "dns", "http", "icmp"} {
		s, ok := reg.Get(name)
		if !ok {
			continue
		}
		v := buildLayerSchemaView(s)
		for f, fv := range v.Fields {
			if strings.TrimSpace(fv.Description) == "" {
				t.Errorf("%s.%s 的 description 是空的（常用层必须说明齐全）", name, f)
			}
		}
	}
}

// applyFieldNotes 是"按字段名共享"的核心：通用说明先套上，层专属说明只对
// 该层生效，registry 自带的说明永远优先。三者叠加顺序错了，模型看到的就会
// 是别的层的含义（isis.priority 被说成 802.1p 就是这么回事）。
func TestFieldNotePrecedence(t *testing.T) {
	reg := layers.DefaultRegistry()
	get := func(layer, field string) string {
		s, ok := reg.Get(layer)
		if !ok {
			t.Fatalf("层 %q 未注册", layer)
		}
		return buildLayerSchemaView(s).Fields[field].Description
	}
	// 层专属说明赢通用说明。
	if d := get("isis", "priority"); strings.HasPrefix(d, "优先级（含义随层") {
		t.Errorf("isis.priority 用了 vlan 的说法: %q", d)
	}
	if d := get("vlan", "priority"); !strings.Contains(d, "802.1p") {
		t.Errorf("vlan.priority 没拿到层专属说明: %q", d)
	}
	// registry 自带说明赢补充表：udp.mtu 有 registry 说明，不得被通用表覆盖。
	if d := get("udp", "mtu"); strings.Contains(d, "用接口默认") {
		t.Errorf("udp.mtu 被通用说明覆盖了 registry 说明: %q", d)
	}
	// 通用说明只填空字段：同一字段名在另一层无专属说明时拿到通用说明。
	if d := get("h323", "src_port"); d == "" {
		t.Errorf("h323.src_port 没拿到通用说明")
	}
}

// 按字段名共享说明有个硬前提：这个名字在所有层里必须是同一个东西、同一个
// 类型。注册表里恰恰不是——handshake 在 tcp/sctp 是 bool 缺省 true，在
// wireguard 另有含义；concurrent 在 tcp 是 bool、在 hl7 是数量；sequence 在
// icmp 是 uint16 序号、在 gre 是 bool。这类名字一旦进通用表，必然对某些层
// 是错的，所以本测试按注册表的实际 type 核对：同名不同型 ⇒ 不许走通用说明。
func TestSharedNotesOnlyForTypeStableFields(t *testing.T) {
	reg := layers.DefaultRegistry()
	typeOf := map[string]map[string]string{} // field -> layer -> type
	for _, name := range reg.List() {
		s, ok := reg.Get(name)
		if !ok {
			continue
		}
		for f, fd := range s.Fields {
			if typeOf[f] == nil {
				typeOf[f] = map[string]string{}
			}
			typeOf[f][name] = fd.Type
		}
	}
	// 数值宽度不同不算分叉（uint8/uint16/int 对"端口/优先级"是同一个概念），
	// 但跨到 string/bool/list/object 就是两种东西了。
	kind := func(ty string) string {
		switch ty {
		case "int", "uint8", "uint16", "uint32", "uint64", "float", "uint", "int64":
			return "number"
		case "map":
			return "object"
		}
		return ty
	}
	for f := range commonFieldNotes {
		kinds := map[string]bool{}
		for _, ty := range typeOf[f] {
			kinds[kind(ty)] = true
		}
		if len(kinds) > 1 {
			t.Errorf("字段 %q 在注册表里有多种类型族 %v，不能放进通用说明表", f, kinds)
		}
	}
	// 反向：按层分叉的那几个字段必须有层专属说明。
	for _, c := range []struct{ layer, field string }{
		{"icmp", "sequence"}, {"gre", "sequence"}, {"tcp", "handshake"},
		{"wireguard", "handshake"}, {"tcp", "concurrent"}, {"ip", "ttl"},
	} {
		if strings.TrimSpace(layerFieldNotes[c.layer][c.field]) == "" {
			t.Errorf("%s.%s 类型/语义按层分叉，缺层专属说明", c.layer, c.field)
		}
	}
}
