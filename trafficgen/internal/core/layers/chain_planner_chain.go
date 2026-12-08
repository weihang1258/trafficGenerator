package layers

import (
	"fmt"
	"strings"

	"github.com/trafficgen/trafficgen/internal/core"
)

// Package layers is part of the layer-chain architecture (v3) for
// the trafficgen core. This file is one of the five chain_planner*.go
// files split from the original monolithic chain_planner.go
// (T1.3 of docs/superpowers/plans/2026-09-03-layerchain-implementation.md).
//
// Original file: 2,893 lines (5 sections, 65 functions).
// This file: chain_planner_chain.go
//   - Chain completion, validation, generator instantiation, applySpecToChain (chain lifecycle).
//
// Per-package conventions: type names (ChainPlanner, FlowMeta, etc.)
// are package-local; only file boundaries change.

func flowMetaFor(spec core.FlowSpec) FlowMeta {
	// CksumEngine 恒挂（T3.3）：IPCksumComputer 无状态、零成本，端到端
	// 校验器/集成测试经 Meta.CksumEngine 复算 IPv4 头校验和与伪头求和
	// （生成路径的 builder 内联计算不变，此句柄只作对拍用途）。
	return FlowMeta{
		// 层 Meta.SrcMAC/DstMAC 只作"eth 层名下的角色"占位：帧 L2 由各生成器/
		// l2For 解析 spec.DstMAC(对端)→spec.SrcMAC(本端)，或协议层自行推导。
		// 故意留空——填 spec 值会让生成器的"Meta 兜底"抢在 emit 的组播推导
		// 之前（ARP 请求广播、SSDP/DHCP 组播），且角色在此处是反的。
		SrcMAC: "", DstMAC: "",
		SV: spec.SV, GOOSE: spec.GOOSE, ARP: spec.ARP, ISIS: spec.ISIS, ICMPv6: spec.ICMPv6, ICMP: spec.ICMP, H323: spec.H323, MPLS: spec.MPLS, NGAP: spec.NGAP, Telnet: spec.Telnet, SIP: spec.SIP, Radius: spec.Radius,
		FlowIndex:   spec.FlowIndex,
		CksumEngine: NewIPCksumComputer(),
	}
}

// flowID mirrors the legacy per-flow ID format// "srcIP-dstIP-srcPort-dstPort"（每 flow 唯一标识）。
func flowID(spec core.FlowSpec) string {
	return fmt.Sprintf("%s-%s-%d-%d", spec.SrcIP, spec.DstIP, spec.SrcPort, spec.DstPort)
}

// completedChain completes the derived chain and validates it, applying the
// V4/V5 exemption for the synthesized chain (末层即协议层本身)。Result is
// cached — a pure function of (name, chain, registry); callers must not
// mutate the returned slice or its layers' Config maps (applySpecToChain
// copies per-Plan, so the cached chain is never written).
func (p *ChainPlanner) completedChain() ([]Layer, error) {
	p.mu.Lock()
	if p.completed != nil || p.completedErr != nil {
		chain, err := p.completed, p.completedErr
		p.mu.Unlock()
		return chain, err
	}
	p.mu.Unlock()
	chain, err := p.completedChainUncached()
	p.mu.Lock()
	p.completed, p.completedErr = chain, err
	p.mu.Unlock()
	return chain, err
}

func (p *ChainPlanner) completedChainUncached() ([]Layer, error) {
	r := p.effectiveRegistry()
	// P2c: user-supplied chain — already completed+validated by ValidateLayers
	// (BuildLayersPlanner 补全后传入, CRITICAL-1 修复)。Generator precheck runs
	// here so a chain containing a layer with no implemented generator fails
	// Plan synchronously (不静默空流).
	if p.chain != nil {
		if len(p.chain) == 0 {
			return nil, fmt.Errorf("layers: empty layer chain")
		}
		for _, l := range p.chain {
			if _, err := newGenerator(l.Name); err != nil {
				return nil, err
			}
		}
		return p.chain, nil
	}
	if !r.Has(p.name) {
		return nil, fmt.Errorf("layers: unknown layer %q", p.name)
	}
	chain, err := r.CompleteChain([]Layer{{Name: p.name}})
	if err != nil {
		// CompleteChain 末尾自带 validateChain，会先拦 V4/V5"末层必须是终结层"
		// （complete.go 补全后统一校验）。合成链的末层就是协议层本身
		// （类名即末层，tcp 独立 flow），属豁免场景。
		if !isTerminalEndError(err) {
			return nil, err
		}
		s, _ := r.Get(p.name)
		if len(s.InnerRequired) > 0 {
			// 隧道层补全会把末层换成内层起点（gre → [ip, gre, ip]），
			// 末层不再是协议层 → 不豁免。
			return nil, err
		}
		// 手动补全：depends_on 只向外插，末层保持协议层（tcp → [ip, tcp]）。
		chain = completeSynthesized(r, p.name)
	}
	if err := p.validateChainForPlanner(r, chain); err != nil {
		return nil, err
	}
	// 预检生成器可实例化（review：实例化失败曾导致 Plan 静默空流——新层
	// 已注册但生成器未实现时，错误被驱动阶段吞掉）。终结层与内置层在此
	// 同步报错，与 Validate 口径一致。
	for _, l := range chain {
		if _, err := newGenerator(l.Name); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

// completeSynthesized completes a synthesized chain manually for the V4-exempt
// case: CompleteChain's internal validation rejects a transport last layer, so
// the exemption path rebuilds the chain by iteratively inserting depends_on
// layers outward (等价 CompleteChain 第一趟；depends_on 只向外插，末层永远是
// 协议层本身)。Synthesized chains start from a bare protocol name and carry
// no config, so no layer config can be lost.
func completeSynthesized(r *Registry, name string) []Layer {
	chain := []Layer{{Name: name}}
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(chain); i++ {
			s, _ := r.Get(chain[i].Name)
			for _, dep := range s.DependsOn {
				if outerHas(chain, i, dep) {
					continue
				}
				chain = append(chain[:i], append([]Layer{{Name: dep}}, chain[i:]...)...)
				changed = true
				i++ // 跳过刚插入的层
			}
		}
	}
	return chain
}

// completeChainPreservingConfig completes a USER-written chain manually for
// the V4-exempt single-layer case (P2c): same depends_on-outward insertion as
// completeSynthesized, but the user's original layer config is preserved on
// its layer (completeSynthesized starts from a bare protocol name and would
// drop it). Called when CompleteChain rejects the chain only on the
// terminal-layer rule; the completed chain drives generation (BuildLayersPlanner),
// so dropping config would silently generate schema-default packets.
func completeChainPreservingConfig(r *Registry, user []Layer) []Layer {
	chain := make([]Layer, len(user))
	copy(chain, user)
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(chain); i++ {
			s, _ := r.Get(chain[i].Name)
			for _, dep := range s.DependsOn {
				if outerHas(chain, i, dep) {
					continue
				}
				chain = append(chain[:i], append([]Layer{{Name: dep}}, chain[i:]...)...)
				changed = true
				i++ // 跳过刚插入的层
			}
		}
	}
	return chain
}

// validateChainForPlanner validates the completed chain. The transport layer
// as last layer is legal for a chain whose outermost layer is the protocol
// itself (a standalone tcp flow); the registry's V4/V5 rule exists for
// USER-written chains, which must end in a terminal layer. ChainPlanner
// bypasses only that last-layer-terminal check and keeps every other rule
// (V1-V3, V6-V10) intact.
func (p *ChainPlanner) validateChainForPlanner(r *Registry, chain []Layer) error {
	if len(chain) == 0 {
		return fmt.Errorf("layers: empty layer chain")
	}
	// 第14轮 B9：跨层未知字段聚合——逐层收集 unknown-field 错误一次全报
	// （文档承诺 "all reported at once"；此前 return 首层即停，tcp 层的
	// 未知字段要修完 ip 层后才可见）。V9 其余（范围类）错误维持 fail-fast。
	var unknownErrs []string
	for _, l := range chain {
		err := r.ValidateLayerConfig(l)
		if err == nil {
			continue
		}
		if strings.Contains(err.Error(), "unknown field") {
			unknownErrs = append(unknownErrs, err.Error())
			continue
		}
		return err
	}
	if len(unknownErrs) > 0 {
		return fmt.Errorf("%s", strings.Join(unknownErrs, "; "))
	}
	if err := r.ValidateChain(chain); err != nil {
		if isTerminalEndError(err) && chain[len(chain)-1].Name == p.name {
			// 豁免：合成链的末层就是协议层本身（tcp/udp 独立 flow）。
			// 用户手写的链（将来经解析层）仍走完整 V4/V5。
			return nil
		}
		return err
	}
	return nil
}

// isTerminalEndError reports whether the error is the V4/V5 "must end with a
// terminal layer" family.
func isTerminalEndError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "must end with a terminal layer")
}

// instantiateGens instantiates the generator for every chain layer, inner →
// outer (索引对齐 chain：gens[i] 对应 chain[i])。与 completedChain 的预检
// 合并使用：结构性错误（生成器未实现）在 Plan 同步报错，不再被 drive
// goroutine 吞掉。
func instantiateGens(chain []Layer) ([]LayerGenerator, error) {
	gens := make([]LayerGenerator, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		gen, err := newGenerator(chain[i].Name)
		if err != nil {
			return nil, err
		}
		// D-SIP-2 WP-D 双模式分派钩子：GenEvents() 无参（mqtt 纯事件模式
		// 无此问题），链形状感知的生成器（sip 自驱/事件双模式）在实例化期
		// 拿到完整链——早于 Plan 的 assertEventWiring 与 drive 的
		// GenEvents() 检查两处调用点。未实现者不受影响。
		if ca, ok := gen.(interface{ InitChain([]Layer) }); ok {
			ca.InitChain(chain)
		}
		gens[i] = gen
	}
	return gens, nil
}

// assertEventWiring validates the event-wiring contract synchronously
// (review 波 3 修复)：when the last layer's generator is an event producer
// (GenEvents != nil), the transport layer beneath it must be a TCP or UDP
// generator — the only two generators that consume Meta.Events. Any other
// transport (gre, ...) is a chain-configuration error that must fail Plan
// synchronously instead of being swallowed by the drive goroutine.
// T13 泛化：transport 按生成器类型定位（tls 链 [ip→tcp→tls→http] 的 tcp 在
// index 1，不在 len-2——tls 是 transport 之内的事件变换器，不产包）；终结层
// 与 transport 之间的每层必须是事件变换器（EventTransformer 标记），否则
// 结构性错误同步拒绝（变换器不实现标记会在 drive 静默透传/关闭事件流）。
// 无事件生成器（独立 [ip→tcp]/[ip→udp] flow）时不检查。
func assertEventWiring(chain []Layer, gens []LayerGenerator) error {
	if len(chain) < 2 {
		return nil
	}
	lastGen := gens[len(chain)-1]
	eg, ok := lastGen.(interface{ GenEvents() EventGenerator })
	if !ok || eg.GenEvents() == nil {
		return nil
	}
	transportIdx := transportIndex(gens)
	if transportIdx < 0 {
		// 链中无 TCP/UDP 生成器：终结层相邻内层（len-2）必须能消费事件。
		// 旧语义（波 3）：该位置不是 tcp/udp → "cannot consume terminal
		// events"。transportIndex 找不到时必然走 default（否则就会找到）。
		return fmt.Errorf("layers: layer %q cannot consume terminal events (unsupported transport generator %T)",
			chain[len(chain)-2].Name, gens[len(chain)-2])
	}
	// 终结层与 transport 之间的层必须是事件变换器（tls）。
	for i := transportIdx + 1; i < len(chain)-1; i++ {
		tr, ok := gens[i].(EventTransformer)
		if !ok || !tr.TransformEvents() {
			return fmt.Errorf("layers: layer %q cannot transform terminal events (unsupported transformer %T)",
				chain[i].Name, gens[i])
		}
	}
	return nil
}

// transportIndex returns the index of the transport generator (tcp/udp) in
// gens, or -1. 类型扫描而非 len-2 定位：tls 隧道链 [ip→tcp→tls→http] 的
// len-2 是 tls（TLS record 是 TCP payload，tls 在 tcp 之内），传输层按
// 生成器类型唯一确定。
func transportIndex(gens []LayerGenerator) int {
	for i, gen := range gens {
		switch gen.(type) {
		case *TCPGenerator, *UDPGenerator:
			return i
		}
	}
	return -1
}

// layerNames renders the chain names for error messages.
func layerNames(chain []Layer) string {
	names := make([]string, len(chain))
	for i, l := range chain {
		names[i] = l.Name
	}
	return "[" + strings.Join(names, " → ") + "]"
}

// isDynObject reports whether a layer config value is a dynamic object
// (同键二态的对象写法：有 strategy 键的 map）。applySpecToChain 用它识别
// "用户显式写的动态值"——对象不得进生成器（生成器只收标量），也不得被
// spec 缺省值顶掉（对象存在本身就是显式标记）。
func isDynObject(v interface{}) bool {
	m, ok := v.(map[string]interface{})
	if !ok || m == nil {
		return false
	}
	_, has := m["strategy"]
	return has
}

// chainMACs 把用户链上 eth 层显式写的 MAC 回填 spec（仅静态标量；动态对
// 象由 worker 的 resolveLayerTuple 逐流解析，这里不碰）。没有 eth 层时 spec
// 保持原值，交由 Plan 的 eth 层缺省兜底补默认。
//
// 注意角色：flat 路径 spec.SrcMAC=eth.src_mac、spec.DstMAC=eth.dst_mac；
// 而 l2For 会把 spec 原样放进 up 方向（SrcMAC→帧源、DstMAC→帧目的），且
// 终结层按 spec.SrcMAC 作帧源。逐包核对下，链路径要得到 eth.src_mac 作为
// 帧源，必须写 spec.DstMAC —— 这是既有链路径的语义，保持不动。
func (p *ChainPlanner) chainMACs(spec core.FlowSpec) core.FlowSpec {
	for _, l := range p.chain {
		if l.Name != "eth" {
			continue
		}
		if v, has := l.Config["src_mac"]; has && !isDynObject(v) {
			if s, ok := v.(string); ok && s != "" {
				spec.DstMAC = s
			}
		}
		if v, has := l.Config["dst_mac"]; has && !isDynObject(v) {
			if s, ok := v.(string); ok && s != "" {
				spec.SrcMAC = s
			}
		}
		break
	}
	return spec
}

func (p *ChainPlanner) applySpecToChain(chain []Layer, spec core.FlowSpec) []Layer {
	r := p.effectiveRegistry()
	out := make([]Layer, len(chain))
	// D-GRE-2 §1：首个 ip 层是外层（隧道端点），后续 ip 层是内层（隧道载荷
	// 源）。内层地址权威=内层 ip 层显式标量，缺席才回填 spec 值（=外层值，
	// D-GRE-1 兼容）——spec 广播只作用外层，消除"内层 v6 被外层 v4 静默
	// 顶掉"（2026-09-15 探针 A）。内层 ttl/dscp/ecn/frag_offset 不注入
	// spec 值：这些字段只认内层层配置（inner_ttl 决策 C1）。
	seenIP := false
	for i, l := range chain {
		// 以 schema 默认值为底（手动值 > 默认值：只覆盖用户显式写的）。
		s, _ := r.Get(l.Name)
		cfg := make(map[string]interface{}, len(s.Fields))
		for k, f := range s.Fields {
			if f.Default != nil {
				cfg[k] = f.Default
			}
		}
		for k, v := range l.Config {
			cfg[k] = v
		}
		switch l.Name {
		case "ip":
			innerIP := seenIP
			seenIP = true
			if innerIP {
				// 内层 ip 层（隧道载荷）：用户显式标量保留；动态对象沿
				// 外层同款防御（ValidateLayers 已拒内层动态，引擎直调
				// 路径仍需防对象进生成器）；缺席回填 spec 值；spec 空时
				// 删 schema 默认（同外层 LOW-1 语义）。
				if v, has := l.Config["src"]; has && isDynObject(v) {
					if spec.SrcIP != "" {
						cfg["src"] = spec.SrcIP
					} else {
						delete(cfg, "src")
					}
				} else if _, has := l.Config["src"]; !has {
					if spec.SrcIP != "" {
						cfg["src"] = spec.SrcIP
					} else {
						delete(cfg, "src")
					}
				}
				if v, has := l.Config["dst"]; has && isDynObject(v) {
					if spec.DstIP != "" {
						cfg["dst"] = spec.DstIP
					} else {
						delete(cfg, "dst")
					}
				} else if _, has := l.Config["dst"]; !has {
					if spec.DstIP != "" {
						cfg["dst"] = spec.DstIP
					} else {
						delete(cfg, "dst")
					}
				}
				// 内层 ttl/dscp/ecn/frag_offset：不注入 spec 值（用户
				// 显式层值 > schema 默认，恒不被 spec 顶掉）。
				out[i] = Layer{Name: l.Name, Config: cfg}
				continue
			}
			// 外层 ip 层（隧道端点/普通链唯一 ip 层）：现行为不变。
			// 只有 spec 显式写了 IP 才注入层 config；spec IP 为空时**移除**
			// schema 默认的 10.0.0.1/20.0.0.1（review LOW-1 修复）：legacy
			// 语义是"spec IP 空 → L3 空"，链上 ip 层默认只服务独立 ip flow
			// 的合成链，不允许把默认 IP 静默注入包（与 legacy L3Base 一致）。
			// 安全前提（review 注记）：此处只可能删除 **schema 注入的默认值**
			// ——合成链（completeSynthesized/CompleteChain 以 {Name:name} 起步）
			// 的 ip 层 Config 恒为 nil，delete 无对象可删；用户手写链（P2c，
			// NewChainPlannerFromChain 的 p.chain）的 ip 层 config 也可能含
			// 用户显式 src/dst——spec.SrcIP 空时 delete 会移除它们。用户链
			// 的 ip 层 config 由 ValidateLayers 校验（V9 字段范围），spec 空
			// IP 时删掉层 config 的 src/dst 与 legacy "spec IP 空 → L3 空"
			// 语义一致（用户要固定 IP 应在 flat spec 写 src_ip）。
			//
			// 同键二态（D-FTP-2 v2 用户裁定）：层值是动态对象（有 strategy
			// 键的 map）时，spec 值是 worker resolveLayerTuple 的逐流解析
			// 结果——对象写法即显式标记，注入的是解析值不是 spec 缺省。
			// 反之对象直接进生成器报 "cannot convert"。isDynObject 判定在
			// 注入前：对象层值 + 空 spec 值（flowIndex 尚未解析/直接 Plan）
			// 时仍删对象，避免对象捅进生成器。
			// spec 值注入判定（D-DNS-2 sweep 存量红修复）：flat 面
			// MapToFlowSpec 对空 cfg 填 DefaultSrcIP/DefaultDstIP——那是
			// **缺省填充不是用户意图**，不得顶掉链层显式值（全局原则
			// "手动值 > 默认值"；suite 实测 v6 链层地址被顶成 v4 缺省，
			// ipv6.version 空）。spec 值只在"非缺省"或"链层无显式值"时
			// 注入；链层显式值 + spec 缺省值并存 → 链层赢。
			userSrc, hasUserSrc := l.Config["src"]
			userDst, hasUserDst := l.Config["dst"]
			userSrcScalar := hasUserSrc && !isDynObject(userSrc)
			userDstScalar := hasUserDst && !isDynObject(userDst)
			if v, has := l.Config["src"]; has && isDynObject(v) {
				if spec.SrcIP != "" {
					cfg["src"] = spec.SrcIP
				} else {
					delete(cfg, "src")
				}
			} else if spec.SrcIP != "" && !(spec.SrcIP == core.DefaultSrcIP && userSrcScalar) {
				cfg["src"] = spec.SrcIP
			} else if !userSrcScalar {
				delete(cfg, "src")
			}
			if spec.DstIP != "" && !(spec.DstIP == core.DefaultDstIP && userDstScalar) {
				cfg["dst"] = spec.DstIP
			} else if !userDstScalar {
				// 波 5c：rip 链 spec.DstIP 为空时不删 schema 默认——RIP 生成器
				// 按版本推导默认目标（v1/v2→224.0.0.9、ng→FF02::9），事件级
				// 覆盖后 ip 层 dst 覆盖被标记跳过，schema 默认只服务最终回退。
				// 波 5d：dhcp 链同款——DHCP 生成器按角色推导默认目标（缺省
				// 广播 255.255.255.255，resolveIPs 语义），事件级覆盖后 ip 层
				// dst 覆盖同样被标记跳过，schema 默认只服务最终回退。
				if !isRIPChain(chain) && !isDHCPChain(chain) && !isDHCPv6Chain(chain) {
					delete(cfg, "dst")
				}
			}
			// 同键二态（dst 同 src）：动态对象写法即显式标记，spec 值是
			// 逐流解析结果，与静态标量同路径注入（对象本身已在上式被解析
			// 值覆盖，不会进生成器）。
			if v, has := l.Config["dst"]; has && isDynObject(v) && spec.DstIP == "" {
				delete(cfg, "dst")
			}
			if spec.TTL != 0 {
				cfg["ttl"] = uint8(spec.TTL)
			}
			if spec.DSCP != 0 {
				cfg["dscp"] = uint8(spec.DSCP)
			}
			if spec.ECN != 0 {
				cfg["ecn"] = uint8(spec.ECN)
			}
			if spec.FragOffset != 0 {
				cfg["frag_offset"] = uint16(spec.FragOffset)
			}
		case "udp":
			// 与 tcp 同构：spec 端口直接注入 udp 层（独立 [ip→udp] flow）。
			// 终结层链（[ip→udp→dns/ntp/snmp/syslog]，波 4）同款注入：
			// udp 层生成器从层 config 读端口装配数据报（src/dst 换向用
			// cfg.srcPort/dstPort，validateSpecBase 已默认化终结层协议端口）。
			// UDPConfig 无 schema 字段，经 FlowMeta.UDP 直传生成器。
			// 同键二态（D-FTP-2 v2）：层值是动态对象时，对象本身不是可用
			// 端口——逐流真相在 spec（worker resolveLayerTuple 已把 LayerDyn
			// 解析值写入 spec.SrcPort/DstPort）。对象 + 非零 spec → 注入
			// 解析值替换对象；对象 + 零 spec（直接 Plan 未逐流解析）→ 剥离
			// 对象回 schema 默认。剩下分支维持无条件注入（udp 无层值优先）。
			if v, has := l.Config["src_port"]; has && isDynObject(v) {
				if spec.SrcPort != 0 {
					cfg["src_port"] = uint16(spec.SrcPort)
				} else {
					delete(cfg, "src_port")
				}
			} else {
				cfg["src_port"] = uint16(spec.SrcPort)
			}
			if v, has := l.Config["dst_port"]; has && isDynObject(v) {
				if spec.DstPort != 0 {
					cfg["dst_port"] = uint16(spec.DstPort)
				} else {
					delete(cfg, "dst_port")
				}
			} else {
				cfg["dst_port"] = uint16(spec.DstPort)
			}
		case "tcp":
			// 层值优先（Task 6 修正 + 动态对象豁免）：用户在 tcp 层显式写的
			// src_port/dst_port 是链形状的四元组真相，不得被 spec.SrcPort/
			// DstPort 覆盖——扁平键在 Task 5 判死后，spec 端口对链形状恒为
			// mapToFlowSpec 的缺省值（12345/80），无条件注入会把用户层值顶掉
			// （txindex_dual 实测 22000 被顶成 12345）。仅当层内未显式写时
			// 才注入 spec 值（独立 [ip→tcp] flow 的 flat 语义保留；多流自动
			// 递增也走 spec 注入路径，此时层内必然没写标量端口——写了会被
			// checkLayerChainStaticCopy 拒绝）。
			// 同键二态（D-FTP-2 v2 用户裁定）：层值是动态对象（map，有
			// strategy 键）时同样是用户显式值——逐流真相在 spec（worker 的
			// resolveLayerTuple 已把 LayerDyn 解析值写入 spec.SrcPort/
			// DstPort，parseLayerDyn→LayerDyn）。对象本身不是可用端口，
			// 不得进生成器：非零 spec 即注入解析值替换对象；零 spec（直接
			// Plan 未逐流解析）则剥离回 schema 默认。标量层值保持层值优先，
			// 不动（Task 6 修正）。
			if v, has := l.Config["src_port"]; !has {
				cfg["src_port"] = uint16(spec.SrcPort)
			} else if isDynObject(v) {
				if spec.SrcPort != 0 {
					cfg["src_port"] = uint16(spec.SrcPort)
				} else {
					delete(cfg, "src_port")
				}
			}
			if v, has := l.Config["dst_port"]; !has {
				cfg["dst_port"] = uint16(spec.DstPort)
			} else if isDynObject(v) {
				if spec.DstPort != 0 {
					cfg["dst_port"] = uint16(spec.DstPort)
				} else {
					delete(cfg, "dst_port")
				}
			}
			// ftp 链强制并发会话语义（mms/cwmp 同款）：FTP 多会话/数据通道
			// 靠事件 SrcPort/DstPort 覆盖合成独立 connKey；concurrent=true
			// 使 tcp 层按 key 独立建连/恢复 seq/流末统一挥手。termination
			// 保持 true，会话/数据 CloseConn 内联挥手（sawEvent 守卫防双 FIN）。
			if isFTPChain(chain) {
				cfg["concurrent"] = true
			}
			// dcerpc 链并发会话语义（ftp/edp 同款）：EPM 会话与 dynamic 会话
			// 靠事件 SrcPort/DstPort 覆盖合成独立 connKey；concurrent=true
			// 使 tcp 层按 key 独立建连/恢复 seq/流末统一挥手（termination
			// 保持 true——RPC 连接正常关闭）。
			if isDCERPCChain(chain) {
				cfg["concurrent"] = true
			}
			// mms 链强制并发会话语义（同 http 链强制 legacy 模式）：MMS 关联
			// 会话不挥 TCP 手（设计 §6.1 connect_establish 7 帧止于 DT2；所有
			// case 包数均不含 FIN），multiSession 是并发会话（按 SrcPort 保持
			// 独立连接，事件循环恢复 seq 状态）。层链 case（cases/mms.json）
			// 没有顶层 tcp 子映射 → spec.TCP 为 nil，注入必须在 nil 检查之外。
			if isMMSChain(chain) {
				if t := spec.TCP; t != nil {
					if t.MSS != 0 {
						cfg["mss"] = uint16(t.MSS)
					}
					if t.WindowSize != 0 {
						cfg["window_size"] = uint16(t.WindowSize)
					}
					if t.InitialSeq != 0 {
						cfg["initial_seq"] = t.InitialSeq
					}
				}
				cfg["termination"] = false
				cfg["concurrent"] = true
			}
			// cwmp 链强制并发会话语义（isMMSChain 同款）：两种触发——
			// (a) spec.CWMP.Flows 存在：flows[] 副连接在主会话事件流中途插入
			// 独立四元组（副连接 GET/PUT + CloseConn 挥手），顺序挥旧握新语义
			// 会把副连接与主会话搅成同一连接状态；per-connKey 并发恢复才是
			// 正确语义（设计 §5 流关联）。(b) spec.CWMP.Concurrent：生成器按
			// 事务索引 round-robin 交织多会话事件（用例 #96 cwmp_concurrent_
			// sessions），tcp 层若仍是顺序挥旧握新，每次交织切换都 teardown+
			// 重握手（事件数 ×7 包风暴，双会话 4 事件实测 64 包而非 22）。
			// 这里的竞争是同一 chain planner 内的串行事件流（生成器侧
			// round-robin 交织由 cwmp layer_gen 发射顺序决定，tcp 层按 key
			// 恢复 seq——非并发锁竞争），concurrent=true 仅切换连接状态索引方式。
			if isCWMPChainWithFlows(chain) && spec.CWMP != nil &&
				(len(spec.CWMP.Flows) > 0 || spec.CWMP.Concurrent) {
				cfg["concurrent"] = true
			}
			// mmse 链并发会话语义（cwmp 同款）：spec.MMSE.Concurrent（或任
			// 一会话级声明）→ tcp 层 concurrent=true——否则顺序挥旧握新会把
			// round-robin 交错的会话切换搅成 teardown+重握手风暴（D-MMSE-1
			// 裁定2，契约 §5 并发会话）。会话级声明与 config 级同语义
			//（layer_gen 会话级 flag 升级全局交错——终审修轮 F-L5 对齐：
			// tcp 透传同步认会话级，免交错+顺序 tcp 风暴不一致）。
			if isMMSEChain(chain) && spec.MMSE != nil {
				mmseConcurrent := spec.MMSE.Concurrent
				for i := range spec.MMSE.Sessions {
					if spec.MMSE.Sessions[i].Concurrent {
						mmseConcurrent = true
						break
					}
				}
				if mmseConcurrent {
					cfg["concurrent"] = true
				}
			}
			// edp 链并发会话语义（cwmp/mmse 同款）：spec.EDP.Concurrent（或任
			// 一会话级声明）→ tcp 层 concurrent=true——否则顺序挥旧握新会把
			// round-robin 交错的会话切换搅成 teardown+重握手风暴（D-EDP-1
			// 裁定6，契约 §5 并发会话）。会话级声明与 config 级同语义。
			if isEDPChain(chain) && spec.EDP != nil {
				edpConcurrent := spec.EDP.Concurrent
				for i := range spec.EDP.Sessions {
					if spec.EDP.Sessions[i].Concurrent {
						edpConcurrent = true
						break
					}
				}
				if edpConcurrent {
					cfg["concurrent"] = true
				}
			}
			// xmrmining 链并发会话语义（edp/mmse 同款）：spec.XMR.Concurrent
			//（或任一会话级声明）→ tcp 层 concurrent=true（D-XMR-1 裁定10，
			// 契约 §5 C-07 并发会话）。
			if isXMRChain(chain) && spec.XMR != nil {
				xmrConcurrent := spec.XMR.Concurrent
				for i := range spec.XMR.Sessions {
					if spec.XMR.Sessions[i].Concurrent {
						xmrConcurrent = true
						break
					}
				}
				if xmrConcurrent {
					cfg["concurrent"] = true
				}
			}
			// D-OCSP-1：ocsp 链并发会话语义（edp/xmr 同款）：sessions[] 多
			// 会话靠事件 SrcPort/DstPort 覆盖合成独立 connKey；concurrent=true
			// 使 tcp 层按 key 独立建连/恢复 seq/流末统一挥手——顺序挥旧握新
			// 语义会把会话切换搅成 teardown+重握手（D-OCSP-1 §12.3 多会话
			// 并发交错；并发会话断言以流内状态为准）。
			if isOCSPChain(chain) && spec.OCSP != nil && len(spec.OCSP.Sessions) > 0 {
				cfg["concurrent"] = true
			}
			// nmea 链会话级 termination:"rst" 翻译（69-nmea §5 正例 46）：
			// 任一会话声明 rst 即切 tcp 层 RST 形态——rst=true 使
			// TCPGenerator 以单帧 RST|ACK(up) 短路收尾（3+N+1），并关
			// termination 抑制 FIN 挥手分支。默认（无声明）保持 FIN：
			// 3+N+4（回归护栏 TestNMEAChainDefaultStillFINTeardown）。
			if len(chain) > 0 && chain[len(chain)-1].Name == "nmea" && nmeaSessionRST(spec.NMEA) {
				cfg["rst"] = true
				cfg["termination"] = false
			}
			if t := spec.TCP; t != nil {
				// http 链强制 legacy http 语义（review LOW-3 修复）：legacy
				// http.go 只读 spec.TCP 的 MSS/InitialSeq（http.go:126-151），
				// 从不读 Handshake/Termination/RST——握手恒全开、无 RST、
				// 窗口恒 schema 默认 65535。http 链在这里除 MSS/InitialSeq 外
				// 一律不注入：开关保持 schema 默认（true/true/false），与
				// legacy http 包序列逐字节一致（126 个 legacy 测试断言 9/11 包、
				// 恒 65535 的窗口）。
				if isHTTPChain(chain) {
					if t.MSS != 0 {
						cfg["mss"] = uint16(t.MSS)
					}
					if t.InitialSeq != 0 {
						cfg["initial_seq"] = t.InitialSeq
					}
					break
				}
				// mapToFlowSpec 已把显式值默认化（getBool(sub,"handshake",true)
				// 等），这里"非零/非空才写"不会丢掉显式 false：显式
				// handshake=false 已存进 t.Handshake，非零判断对 bool 用
				// 直接赋值。MSS/WindowSize/InitialSeq 是数值，0 = 用 schema 默认。
				if t.MSS != 0 {
					cfg["mss"] = uint16(t.MSS)
				}
				if t.WindowSize != 0 {
					cfg["window_size"] = uint16(t.WindowSize)
				}
				if t.InitialSeq != 0 {
					cfg["initial_seq"] = t.InitialSeq
				}
				cfg["handshake"] = t.Handshake
				cfg["termination"] = t.Termination
				cfg["rst"] = t.RST
				// T3.3 retransmit：spec.TCP.Retransmit → tcp 层开关。
				cfg["retransmit"] = t.Retransmit
			}
		case "tls":
			// D-TLS-1 步骤 2：tls 层 sni 同键二态（tcp :406 同款语义）。
			// 标量层值保持层值优先，不动（Task 6 修正同款）；动态对象（map，
			// 有 strategy 键）不是可用 SNI——逐流真相在 spec（worker 的
			// resolveLayerTuple 已把 LayerDyn.TLS.SNI 解析值写入 spec.TLS.SNI，
			// 或 translateTLSSNI 在 ValidateSpec 内直解写入）。对象 + 非空
			// spec.TLS.SNI → 注入解析值替换对象；对象 + 空（直接 Plan 未逐流
			// 解析）→ 剥离回 schema 默认（空 = 不发扩展，生成器 :97 同款）。
			// alpn/version/role 无分支：标量原生直通（零新增代码），对象在
			// ValidateLayers 已被 allowlist 关门拒掉，到不了这里。
			if v, has := l.Config["sni"]; has && isDynObject(v) {
				if spec.TLS != nil && spec.TLS.SNI != "" {
					cfg["sni"] = spec.TLS.SNI
				} else {
					delete(cfg, "sni")
				}
			}
			// D-TLS-2：cert 块同键二态（sni 上段同构）。cert 整体是对象但
			// 无 strategy 键（结构化值，非动态对象）——标量层值优先，不动。
			// 子键级动态（subject/san 的 strategy map）：逐流真相在 spec
			//（resolveLayerTuple 已写 ServerCertificate.Subject/San，
			// 或 translateTLSCert 直解写入）。对象子键 + 非空 spec 解析值
			// → 注入替换；对象子键 + 空 → 删子键（certgen 填默认）。
			if rawCert, has := l.Config["cert"]; has {
				if certMap, isObj := rawCert.(map[string]interface{}); isObj && certMap != nil {
					outCert := make(map[string]interface{}, len(certMap))
					for k, v := range certMap {
						outCert[k] = v
					}
					if v, ok := certMap["subject"]; ok && isDynObject(v) {
						if spec.TLS != nil && spec.TLS.ServerCertificate != nil && spec.TLS.ServerCertificate.Subject != "" {
							outCert["subject"] = spec.TLS.ServerCertificate.Subject
						} else {
							delete(outCert, "subject")
						}
					}
					if v, ok := certMap["san"]; ok && isDynObject(v) {
						if spec.TLS != nil && spec.TLS.ServerCertificate != nil && len(spec.TLS.ServerCertificate.San) > 0 {
							san := spec.TLS.ServerCertificate.San
							if len(san) == 1 {
								outCert["san"] = san[0]
							} else {
								arr := make([]interface{}, len(san))
								for i, s := range san {
									arr[i] = s
								}
								outCert["san"] = arr
							}
						} else {
							delete(outCert, "san")
						}
					}
					cfg["cert"] = outCert
				}
			}
		}
		out[i] = Layer{Name: l.Name, Config: cfg}
	}
	return out
}
