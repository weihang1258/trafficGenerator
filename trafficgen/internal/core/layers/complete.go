package layers

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// completeError is a validation/completion failure with a stable code prefix
// that tests can match (校验错误，§10.2 V1-V10)。
type completeError struct{ msg string }

func (e *completeError) Error() string { return e.msg }

func errf(format string, args ...interface{}) error {
	return &completeError{msg: fmt.Sprintf(format, args...)}
}

// numeric helpers: convert config values to an int64 range for bound checks.
// Supported value kinds: json.Number, float64, int/uint variants (from yaml),
// and numeric strings. 显式 0 与缺失的区分由调用方负责（§6.4）。
// 越界值返回 (0, false)：超 int64 的整数、超出 uint64 的整数、非整数值都算不可转换，
// 调用方对"存在值但不可转换"必须报错，不得静默跳过（防绕过 V9 范围检查）。
func asInt64(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		// 超 int64：若可解析为 float64 且数值本身超 int64 范围 → 不可转换。
		if f, err := n.Float64(); err == nil {
			if f >= float64(1<<63) || f < float64(-1<<63) {
				return 0, false
			}
		}
		return 0, false
	case float64:
		// 非整数值不可转换（1.5 是小数，不能截断成 1 通过范围检查）。
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		return int64(n), n <= 1<<63-1
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		return int64(n), n <= 1<<63-1
	case string:
		i, err := strconv.ParseInt(n, 10, 64)
		return i, err == nil
	case bool:
		if n {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

// IsValidationError reports whether err is a layer-chain validation error.
func IsValidationError(err error) bool {
	_, ok := err.(*completeError)
	return ok
}

// completeDeps runs one dependency-completion sweep over out: for every layer
// whose depends_on is missing outward of it, insert the missing dependency
// just outward of that layer (外层包内层). Returns whether anything was
// inserted. TransportOn substitution skips the default transport when the
// user wrote another usable transport explicitly.
//
// 第一趟/第三趟共用：迭代直到不再插入（外层循环负责迭代）。
func (r *Registry) completeDeps(out []Layer) ([]Layer, bool, error) {
	changed := false
	for i := 0; i < len(out); i++ {
		schema, ok := r.Get(out[i].Name)
		if !ok {
			return nil, false, errf("layers: unknown layer %q in chain %s", out[i].Name, chainString(out))
		}
		for _, dep := range schema.DependsOn {
			if outerHas(out, i, dep) {
				continue // 该层更外层已有此依赖
			}
			// TransportOn 替代：dep 是默认传输层，用户显式写了另一个可用传输层 → 不补默认。
			if len(schema.TransportOn) > 0 && contains(schema.TransportOn, dep) {
				if hasAnyOuter(out, i, schema.TransportOn) {
					continue
				}
			}
			// 插到该层外侧（位置 i），depends_on 顺序 = 从外到内。
			out = append(out[:i], append([]Layer{{Name: dep}}, out[i:]...)...)
			changed = true
			i++ // 跳过刚插入的层，继续检查更内层
		}
	}
	return out, changed, nil
}

// CompleteChain 自动补全层链（§7.3 两趟式，方向按 §12 示例修正）：
//
// 第一趟：硬依赖（depends_on）— 每层更外层方向缺的依赖自动插入到该层外侧，
//
//	迭代直到稳定（新插入层自己的依赖也会被补，如 http 补的 tcp 又缺 ip）。
//	依赖层在外侧：http 需要 tcp 包它 → tcp 在 http 外面 [ip → tcp → http]。
//
// 第二趟：内层起点（inner_required）— 隧道层的直接内层邻居不满足起点要求时补。
// 第三趟：补全回看 — inner_required 插入把内层整体推后一格，被推后层自身的
//
//	depends_on 需要再补一轮（HIGH-1 修复，否则含隧道层链可能 V8 拒绝）。
//
// 关键正确性保证（§7.5 等价性不变量）：
//  1. 每层的全部 depends_on 都在该层更外层方向出现
//  2. 隧道层的直接内层邻居 ∈ inner_required
//  3. 传输层全链唯一（tcp/udp 不重复）
//  4. 终结层全链唯一
//  5. 末层是终结层、传输层/隧道层不在末层
//  6. 二层层（eth/vlan/mpls）只能出现在链最外（开头连续段）
//
// 返回补全后的新链；原链不变。
func (r *Registry) CompleteChain(chain []Layer) ([]Layer, error) {
	if len(chain) == 0 {
		return nil, errf("layers: empty layer chain")
	}
	out := make([]Layer, len(chain))
	copy(out, chain)

	// 第一趟：硬依赖（depends_on）+ 传输层替代（TransportOn），迭代直到稳定。
	// 每层缺的依赖（该层更外层方向没有的）插到该层外侧（位置 i，更外层）。
	// 依赖层在外侧：http 需要 tcp 包它 → tcp 在 http 外面（§12.1 [ip → tcp → http]）。
	// 迭代式处理"新插入层自己的依赖"（如 http 补的 tcp 又缺 ip）。
	//
	// TransportOn 替代（§4.4 注记）：当层的 depends_on 是传输层（默认值），
	// 而用户已显式写了 TransportOn 中的另一个传输层 → 跳过默认，不重复补。
	// 例：{"dns":{}, "tcp":{}} → [ip → tcp → dns]（tcp 覆盖 dns 默认的 udp）。
	// 例：{"http":{}, "udp":{}} → http 的 TransportOn 不含 udp → 仍补 tcp，
	//     之后校验报"传输层重复"（http 不支持 udp）。
	for changed := true; changed; {
		var err error
		out, changed, err = r.completeDeps(out)
		if err != nil {
			return nil, err
		}
	}

	// 第二趟：内层起点（inner_required），隧道层专用。
	for i := 0; i < len(out); i++ {
		schema, ok := r.Get(out[i].Name)
		if !ok {
			return nil, errf("layers: unknown layer %q in chain %s", out[i].Name, chainString(out))
		}
		if len(schema.InnerRequired) == 0 {
			continue
		}
		// 内层直接邻居必须满足起点要求。
		innerIdx := i + 1
		if innerIdx >= len(out) {
			// 隧道层是末层：必须补内层起点。
			out = append(out, Layer{Name: schema.InnerRequired[0]})
			continue
		}
		inner := out[innerIdx].Name
		matches := false
		for _, req := range schema.InnerRequired {
			if inner == req {
				matches = true
				break
			}
		}
		if !matches {
			// 补第一个要求的起点层，插到隧道层内侧。
			out = append(out[:innerIdx], append([]Layer{{Name: schema.InnerRequired[0]}}, out[innerIdx:]...)...)
		}
	}

	// 第三趟：补全回看 — inner_required 插入把隧道层内层整体推后一格，
	// 被推后层自身的 depends_on 可能因此缺失（HIGH-1 修复）。
	// 迭代补依赖直到稳定，保证含隧道层链"新插入层的依赖也被补"（§7.3 声明）。
	for changed := true; changed; {
		var err error
		out, changed, err = r.completeDeps(out)
		if err != nil {
			return nil, err
		}
	}

	// 补全后统一校验（§7.5 等价性不变量）。
	if err := r.validateChain(out); err != nil {
		return nil, err
	}
	return out, nil
}

// outerHas reports whether the layer at index i has a layer named want
// anywhere more outward (smaller index) than it (该层更外层方向是否有某层)。
func outerHas(chain []Layer, i int, want string) bool {
	for k := 0; k < i; k++ {
		if chain[k].Name == want {
			return true
		}
	}
	return false
}

// contains reports whether want is in list.
func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// hasAnyOuter reports whether any of wants appears outward of index i.
// Used by TransportOn substitution (是否已有任一可用传输层在外侧)。
func hasAnyOuter(chain []Layer, i int, wants []string) bool {
	for k := 0; k < i; k++ {
		for _, w := range wants {
			if chain[k].Name == w {
				return true
			}
		}
	}
	return false
}

// transportNames returns the transport layer names (tcp/udp) in chain order,
// used by V3 duplicate-transport error messages.
func transportNames(chain []Layer) []string {
	var names []string
	for _, l := range chain {
		switch l.Name {
		case "tcp", "udp":
			names = append(names, l.Name)
		}
	}
	return names
}

// chainString renders the chain for error messages (层链文本表示)。
func chainString(chain []Layer) string {
	names := make([]string, len(chain))
	for i, l := range chain {
		names[i] = l.Name
	}
	return "[" + strings.Join(names, " → ") + "]"
}

// ValidateChain 校验一条（已补全的）层链，返回第一个违规错误（§10.2 V1-V10）。
func (r *Registry) ValidateChain(chain []Layer) error {
	return r.validateChain(chain)
}

// ValidateLayerConfig checks one layer's config values against its schema
// field ranges（§10.2 V9 字段范围）。Unknown fields are reported too（防拼写错误）。
// 返回值不区分"显式 0"与"缺失"：只对存在且可转换的值做范围检查（§6.4）。
// 转换口径与生成器一致（configUint64，MEDIUM 修复）：bool 不是数值，放进
// 数值字段（window_size/mss/ttl…）必须拒绝——旧实现 asInt64 把 true 当 1
// 放行，生成器 configUint64 拒绝，错误被驱动 goroutine 吞掉 → 静默空流
// （与 CRITICAL-1 同类后果）。bool 字段（handshake 等）无数值边界，跳过
// 数值转换，由生成器 configBool 兜底。
func (r *Registry) ValidateLayerConfig(l Layer) error {
	s, ok := r.Get(l.Name)
	if !ok {
		return errf("layers: unknown layer %q", l.Name)
	}
	names := make([]string, 0, len(l.Config))
	for k := range l.Config {
		names = append(names, k)
	}
	sort.Strings(names)
	// P1-3（2026-10-05 客户端复测）：未知字段一次全报——工具描述承诺
	// "all reported at once"，逐字段 early-return 让模型每轮只见第一个，
	// 多个未知字段要多轮试错。单字段保持历史文案形态（cases 锚词不变）。
	var unknown []string
	for _, k := range names {
		if _, known := s.Fields[k]; !known {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		if len(unknown) == 1 {
			return errf("layers: layer %q: unknown field %q", l.Name, unknown[0])
		}
		quoted := make([]string, len(unknown))
		for i, k := range unknown {
			quoted[i] = fmt.Sprintf("%q", k)
		}
		return errf("layers: layer %q: %d unknown fields: %s (all reported at once; remove them or check spelling via flowb_query_layers action=schema)", l.Name, len(unknown), strings.Join(quoted, ", "))
	}
	for _, k := range names {
		v := l.Config[k]
		f := s.Fields[k] // 已知性由上方预过滤保证
		// D-FTP-3 step 4: dynamic objects (dynamic_value, has strategy key)
		// skip scalar V9 — user chain validated+stripped by ValidateLayers;
		// planner chains carry no dynamic objects (resolved into spec
		// pre-injection), so an object here is internal inconsistency,
		// reject loudly. Non-dynamic structured maps (wire_fault/mailbox/
		// data_channel...) keep legacy path (unbounded fields skip, bounded
		// fields numeric-reject), zero behavior change.
		if m, isObj := v.(map[string]interface{}); isObj {
			if _, looksDyn := m["strategy"]; looksDyn {
				return errf("layers: layer %q field %q must be a scalar (dynamic objects are validated via ValidateLayers)", l.Name, k)
			}
		}
		// D-SCHEMA-1（BUG-05）：声明类型 vs 实收形状检查。此前 Type 纯文档
		// 不参与校验，错形状被 parse* 的 v.([]interface{}) 硬断言静默吞成
		// nil（无错无日志）——客户端按 schema 编程必踩雷。豁免清单=合法
		// 多形字段。动态对象已在上一个分支放行，此处只见标量/静态结构。
		if !typeShapeExempt[l.Name+"."+k] {
			if msg := checkTypeShape(l.Name, k, f.Type, v); msg != "" {
				return errf("%s", msg)
			}
		}
		if f.Min == 0 && f.Max == 0 {
			continue // no numeric bounds declared（bool/字符串字段由生成器转换兜底）
		}
		u, ok := configUint64(v)
		if !ok {
			// 存在值但不可转换（bool、负值、超 uint64 的整数、非整数值）：
			// 必须拒绝，不得静默跳过（防绕过 V9 范围检查，MEDIUM-2 修复；
			// bool 拒绝为 MEDIUM 修复，与生成器 configUint64 口径一致）。
			return errf("layers: layer %q field %q = %v invalid: not a numeric value in [%d,%d]",
				l.Name, k, v, f.Min, f.Max)
		}
		if u == 0 {
			// 显式 0 = "用 schema 默认值"（§6.4 显式 0 ≠ 缺失；与 flat 配置
			// 校验同款：mss 0 合法 → 生成时用默认 1460）。默认值本身在范围
			// 内（registry 保证），0 直接放行。
			continue
		}
		if u < uint64(f.Min) || u > uint64(f.Max) {
			return errf("layers: layer %q field %q = %v invalid: out of range [%d,%d]",
				l.Name, k, v, f.Min, f.Max)
		}
	}
	return nil
}

func (r *Registry) validateChain(chain []Layer) error {
	if len(chain) == 0 {
		return errf("layers: empty layer chain")
	}

	// ---- V7b 先行：L2 终结层（如 ISIS）必须由 eth 承载（LLC/EtherType 载体），
	// 不能走 ip/transport carrier。错误包含 "carrier" 供 case assert。放在 V7 之前：
	// [ip, isis] 补全成 [ip, eth, isis] 后 V7（二层层必须在最外连续段）会先于
	// 载体检查拒绝 eth，报错不含 "carrier"；载体检查必须先于二层层位置检查，
	// 才能给出 isis_neg_ip_carrier 期望的 "carrier" 语义错误。
	for i, l := range chain {
		schema, ok := r.Get(l.Name)
		if !ok {
			continue // V1 reports unknown layer
		}
		if schema.Category != CategoryTerminal {
			continue
		}
		if !contains(schema.DependsOn, "eth") {
			continue
		}
		for k := 0; k < i; k++ {
			if ks, _ := r.Get(chain[k].Name); ks.Category == CategoryNetwork || ks.Category == CategoryTransport {
				return errf("layers: layer %q (l2) must not have an ip/transport carrier, got %q at position %d", l.Name, chain[k].Name, k)
			}
		}
	}

	// ---- 第一遍：逐层静态检查（V1 层名、V4 末层、V7 二层层位置）----
	for i, l := range chain {
		schema, ok := r.Get(l.Name)
		if !ok {
			return errf("layers: unknown layer %q (position %d)", l.Name, i)
		}
		// V7: 二层层只能出现在链最外的"开头连续段"（链首起连续的二层层）。
		// 例：[eth, vlan, vlan, ip, tcp, http] 合法；[ip, vlan, http] 非法。
		if schema.Category == CategoryL2 {
			for k := 0; k < i; k++ {
				if ks, _ := r.Get(chain[k].Name); ks.Category != CategoryL2 {
					return errf("layers: layer %q (l2) must be in the outermost run (position %d)", l.Name, i)
				}
			}
		}
		// V4/V5/V6: 末层必须是终结层，传输层/隧道层/二层层/网络层不能当末层。
		// 含 CategoryNetwork：零终结层链（如 [gre] 补全自产的 [ip, gre, ip]）必须拒绝，
		// 不能只拦 transport/tunnel/l2 而放行 ip 结尾。
		if i == len(chain)-1 {
			switch schema.Category {
			case CategoryTransport:
				return errf("layers: layer chain must end with a terminal layer, got %q (transport) — layers are ordered outermost (L2/L3) first: e.g. [{\"ip\":{...}},{\"tcp\":{...}},{\"http\":{...}}]; the APPLICATION layer is last", l.Name)
			case CategoryTunnel:
				return errf("layers: layer chain must end with a terminal layer, got %q (tunnel)", l.Name)
			case CategoryL2:
				return errf("layers: layer chain must end with a terminal layer, got %q (l2)", l.Name)
			case CategoryNetwork:
				return errf("layers: layer chain must end with a terminal layer, got %q (network)", l.Name)
			}
		}
	}

	// ---- VLAN 栈上限：最多两层（802.1Q + 802.1ad QinQ）。第三层在线上
	// 无法表达（builder 只写两层 tag），必须显式拒绝而不是静默丢弃。
	vlanLayers := 0
	for _, l := range chain {
		if l.Name == "vlan" {
			vlanLayers++
		}
	}
	if vlanLayers > 2 {
		return errf("layers: at most 2 vlan layers are supported (802.1Q + QinQ 802.1ad), got %d", vlanLayers)
	}

	// ---- 第二遍：唯一性（V2 终结层、V3 传输层）----
	// V2 例外：schema.TransformEvents=true 的层（http）在变换器位置不充当终结层
	// ——http_flv 链 [ip→tcp→http→http_flv] 中 http 在倒数第二层（非末层）是
	// 变换器、http_flv 是唯一终结层，不能因计数重复拒绝。standalone http 作为
	// 末层（[ip→tcp→http]）仍计入——V4 保证末层必须是终结层，TransformEvents
	// 标记只豁免"非末层的变换器位置"，不豁免末层。
	terminalCount := 0
	terminalSeen := ""
	transportCount := 0
	// 变换器豁免的前提：链中真有层依赖该终结层（http_flv→http）。只看
	// "非末层位置" 会把 [ip,tcp,http,dns] 的 http 也豁免掉（dns 不依赖
	// http，http 是货真价实的第二个终结层），两个终结层被静默放行成
	// dns-only 流。
	//
	// OptionalOn 一并计入底座关系：schema.go 声明 OptionalOn = "本层 MAY
	// 坐在这些层上（系统不自动插入，用户显式写才启用）"。@ocsp-spnego-ntlm
	// 双 profile：X 声明 DependsOn ["tcp"]+OptionalOn ["http"] 时，显式写了
	// http 的链 [ip,tcp,http,X] 中 http 是 X 的底座而非第二个终结层 —— 此前
	// 只查 DependsOn 导致该链被 dup 拒绝（声明与实现不一致）。存量零影响：
	// 现有 OptionalOn 值只有 tls/eth，无终结层声明 http。
	dependedOn := func(self int, name string) bool {
		for k, inner := range chain {
			if k == self || inner.Name == name {
				continue
			}
			if s, ok := r.Get(inner.Name); ok &&
				(contains(s.DependsOn, name) || contains(s.OptionalOn, name)) {
				return true
			}
		}
		return false
	}
	for i, l := range chain {
		schema, ok := r.Get(l.Name)
		if !ok {
			continue // V1 already reported
		}
		switch schema.Category {
		case CategoryTerminal:
			if schema.TransformEvents && i < len(chain)-1 && dependedOn(i, l.Name) {
				continue // 变换器位置（http_flv 上方的 http）不计终结层
			}
			terminalCount++
			terminalSeen = l.Name
		case CategoryTransport:
			transportCount++
		}
	}
	if terminalCount > 1 {
		return errf("layers: terminal layer %q duplicated (%d terminal layers)", terminalSeen, terminalCount)
	}
	// V3: 传输层全链唯一——计数而非按层名去重（两个同名 tcp 也是重复）。
	// 报错带传输层名（如 udp→tcp duplicate 含 "tcp"），供 postgresql 的
	// UDP 载体负例（kingbase_neg_udp）断言 error_contains "tcp"。
	if transportCount > 1 {
		// D-HL7-1 裁定2：tcp-only 终结层（TransportOn=[tcp]，如 hl7）+
		// 用户显式 udp 载体 → 这是载体契约冲突而非普通重复——DependsOn
		// 自动补的 tcp 与用户 udp 相撞，报锚词 carrier 的专用错误（否则
		// 锚词到不了负例）。
		if len(chain) > 0 {
			last := chain[len(chain)-1]
			ls, lok := r.Get(last.Name)
			// tcp-only 判定：显式 TransportOn=[tcp]，或未声明 TransportOn
			// 时 DependsOn 缺省 tcp 且不收 udp（http/mqtt/smtp 族形态）。
			tcpOnly := lok && func() bool {
				if len(ls.TransportOn) > 0 {
					return len(ls.TransportOn) == 1 && ls.TransportOn[0] == "tcp"
				}
				return contains(ls.DependsOn, "tcp") && !contains(ls.DependsOn, "udp")
			}()
			if lok && tcpOnly {
				for _, l := range chain {
					if l.Name == "udp" {
						return errf("%s chain: udp carrier is not supported — %s rides tcp only (carrier)", last.Name, last.Name)
					}
				}
			}
			// D-BACNET-1：udp-only 终结层（TransportOn=[udp]，如 bacnet）+
			// 用户显式 tcp 载体 → 载体契约冲突，报锚词 carrier（tcpOnly 同构）。
			udpOnly := lok && len(ls.TransportOn) == 1 && ls.TransportOn[0] == "udp"
			if lok && udpOnly {
				for _, l := range chain {
					if l.Name == "tcp" {
						return errf("%s chain: tcp carrier is not supported — %s rides udp only (carrier)", last.Name, last.Name)
					}
				}
			}
		}
		return errf("layers: transport layer duplicated (%d transport layers: %s)", transportCount, strings.Join(transportNames(chain), ", "))
	}

	// ---- 第三遍：顺序必须符合依赖（V8 + 隧道层内层起点）----
	// 每层的 depends_on 必须在它更外层方向出现（例：http 依赖 tcp → tcp 在 http 外层）。
	// TransportOn 替代（§4.4 注记）：dep 是默认传输层，用户显式写了另一可用传输层 → 该默认依赖不算缺失。
	for i, l := range chain {
		schema, ok := r.Get(l.Name)
		if !ok {
			continue
		}
		for _, dep := range schema.DependsOn {
			if len(schema.TransportOn) > 0 && contains(schema.TransportOn, dep) && hasAnyOuter(chain, i, schema.TransportOn) {
				continue // 默认传输层已被用户显式写的另一可用传输层替代
			}
			if !outerHas(chain, i, dep) {
				return errf("layers: layer %q depends on %q which is not outward of it", l.Name, dep)
			}
		}
		// 隧道层：直接内层邻居 ∈ inner_required（补全趟已处理，这里复查）。
		if len(schema.InnerRequired) > 0 && i < len(chain)-1 {
			inner := chain[i+1].Name
			okInner := false
			for _, req := range schema.InnerRequired {
				if inner == req {
					okInner = true
					break
				}
			}
			if !okInner {
				return errf("layers: tunnel layer %q inner layer %q not in inner_required %v", l.Name, inner, schema.InnerRequired)
			}
		}
	}
	return nil
}

// typeShapeExempt lists layer.field keys whose values legitimately take more
// than one JSON shape (getByteSlice-style dual-form readers) — the generic
// declared-type check skips them.
var typeShapeExempt = map[string]bool{
	"openvpn.data_payload":  true, // string 原文 | uint8 数组（getByteSlice 双形）
	"coap.response_payload": true, // []byte：base64 string | uint8 数组（标准 json []byte 双形）
	"coap.payload":          true, // 同上
	"coap.token":            true, // 同上
	"coap.error_payload":    true, // 同上
	"tls.cert":              true, // 专属 validator 接管（tls chain: cert must be an object——锚词更准，勿抢先）
}

// checkTypeShape validates the JSON value shape against the declared field
// type. Returns "" when the shape is acceptable, otherwise a create-time
// rejection message naming the declared type and the received shape.
// D-SCHEMA-1（BUG-05）：静默吞改显式拒。
func checkTypeShape(layer, field, declared string, v interface{}) string {
	if declared == "" {
		return ""
	}
	shape := ""
	switch v.(type) {
	case nil:
		return "" // 缺席/显式 null 的处置归既有语义（V9 numeric-null 等已管）
	case map[string]interface{}:
		shape = "object"
	case []interface{}:
		shape = "list"
	case string:
		shape = "string"
	case bool:
		shape = "bool"
	case float64, int, uint16, uint32, uint64, int64, uint8:
		shape = "number"
	}
	if shape == "" {
		return ""
	}
	ok := false
	switch declared {
	case "list":
		ok = shape == "list"
	case "object":
		ok = shape == "object"
	case "bool":
		// configBool 口径：bool 或 "true"/"false" 字符串皆合法
		ok = shape == "bool" || (shape == "string" && (v.(string) == "true" || v.(string) == "false"))
	case "string", "mac", "ip":
		ok = shape == "string"
	case "uint8", "uint16", "uint32", "uint64", "int", "int8":
		// configUint64 口径：JSON 数值或数字字符串皆合法（非数字串由
		// 既有 V9 转换拒绝——此处放行 string，数值合法性不放松）
		ok = shape == "number" || shape == "string"
	default:
		return "" // 未登记类型（含动态策略对象）不在此检查
	}
	if ok {
		return ""
	}
	return fmt.Sprintf("layers: layer %q field %q declared %s, got %s (check flowb_query_layers action=schema for the expected shape)",
		layer, field, declared, shape)
}
