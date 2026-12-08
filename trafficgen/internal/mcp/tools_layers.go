package mcp

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/trafficgen/trafficgen/internal/core/layers"
)

//go:embed layer_examples.json
var layerExamplesJSON []byte

// layerFieldView is the JSON-safe view of one schema field (说明书字段)。
type layerFieldView struct {
	Type        string      `json:"type"`
	Default     interface{} `json:"default,omitempty"`
	Min         int64       `json:"min,omitempty"`
	Max         int64       `json:"max,omitempty"`
	Required    bool        `json:"required,omitempty"`
	Deprecated  bool        `json:"deprecated,omitempty"`
	Description string      `json:"description"`
}

// layerSchemaView is the JSON-safe view of one layer 说明书, built from
// layers.LayerSchema. It exists because LayerSchema carries Go-typed defaults
// (uint8/uint16/uint32) that encode as raw numbers: json.Marshal on the Go
// structs emits the unquoted number forms ("1460", "1") that LLMs reliably
// parse, while numbers would be ambiguous between ports and enums.
type layerSchemaView struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	// Section 是层在链上的位置（l2/l3/l4/l7），模型据此判断"这个层能放哪"。
	Section string `json:"section,omitempty"`
	// FieldHints 指向解释本层字段语义的地方：proto = 用
	// action=examples&protocol=<proto> 取该协议的真实配置（字段取值都在那里），
	// common = 字段名是跨协议通用的，逐字段 description 已给出含义。
	// 全表 1086 个字段名里 946 个只属于单个协议，逐字段写说明是 100 KB 级
	// 的上下文开销，而模型真正需要的是"去哪看取值"。
	FieldHints  []string                  `json:"field_hints,omitempty"`
	DependsOn   []string                  `json:"depends_on,omitempty"`
	TransportOn []string                  `json:"transport_on,omitempty"`
	OptionalOn  []string                  `json:"optional_on,omitempty"`
	Constraints []string                  `json:"constraints,omitempty"`
	Fields      map[string]layerFieldView `json:"fields"`
	Inner       []layerSchemaView         `json:"inner,omitempty"` // CategoryTunnel only
}

// layerSectionOf maps a registry category to the chain position a newcomer
// thinks in. It is the one thing the schema could not say before: whether a
// layer may sit at the head of the chain, after ip, or as the last one.
func layerSectionOf(cat layers.LayerCategory) string {
	switch cat {
	case layers.CategoryL2:
		return "l2"
	case layers.CategoryNetwork:
		return "l3"
	case layers.CategoryTransport:
		return "l4"
	}
	return "l7"
}

// applyLayerNote 给层视图补 section 与 field_hints。字段级说明走
// commonFieldNotes / layerFieldNotes（按名字共享），协议私有字段一律指向
// examples——不给每个协议写一段说明，那是把上下文开销换个地方付。
func applyLayerNote(v layerSchemaView, s layers.LayerSchema) layerSchemaView {
	v.Section = layerSectionOf(s.Category)
	if s.Category == layers.CategoryTerminal || s.Category == layers.CategoryTunnel {
		v.FieldHints = append(v.FieldHints, "proto: action=examples&protocol="+v.Name)
	} else {
		v.FieldHints = append(v.FieldHints, "common: 字段含义见各字段 description")
	}
	// 协议字段里仍有空说明时，显式指出去哪看——比留空更有用，也不会把
	// 每个协议的取值表塞进 schema。
	missing := 0
	for _, f := range v.Fields {
		if f.Description == "" {
			missing++
		}
	}
	if missing > 0 && s.Category == layers.CategoryTerminal {
		v.FieldHints = append(v.FieldHints, fmt.Sprintf("该层 %d 个字段暂无逐字段说明，取值详见 action=examples&protocol=%s", missing, v.Name))
	}
	return v
}

// commonFieldNotes 是「同名即同义」的字段说明表，按字段名命中，所有层共享。
//
// 为什么按字段名而不是按层：注册表里 108 个层共 1581 个字段位，其中大量沿用
// 同一套名字（dst_port / file_source / sessions / wire_fault / profile …）。
// 一份通用结构才是 schema 该有的形态——模型只读一次就知道每个键什么意思，
// 不需要按协议各读一份（客户端 2026-12-08 明确否掉了「每协议一份 schema」）。
// 补一条说明覆盖的是所有层的同名字段，不是某一个协议。
//
// 判定规则：注册表自己写了 Description 的优先，这里只填空的；字段在本表里
// 有多种含义时（例如 profile 在不同协议里指不同的预置形）写「各协议的具体
// 取值见 action=examples&protocol=<proto>」，不逐协议展开。
var commonFieldNotes = map[string]string{
	// ---- 地址与端口 ----
	"src":         "源 IP（v4 或 v6）。",
	"dst":         "目的 IP（v4 或 v6）。",
	"src_port":    "源端口（0-65535）；0/省略通常表示由引擎按流自动挑选。",
	"dst_port":    "目的端口（0-65535）。",
	"src_mac":     "本端 MAC（XX:XX:XX:XX:XX:XX）。",
	"dst_mac":     "对端 MAC（XX:XX:XX:XX:XX:XX）。",
	"priority":    "优先级（vlan 为 802.1p 0-7；isis/ospf 里是选路优先级，取值见 examples）。",
	"id":          "标识号；vlan 层里就是 VLAN ID（0-4095），其它层含义见 examples。",
	"ttl":         "TTL/跳数上限（v4 为 TTL，v6 为 Hop Limit）。",
	"dscp":        "DSCP 差分服务码点（0-63）。",
	"ecn":         "ECN 显式拥塞通知位（0-3）。",
	"frag_offset": "IP 分片偏移（0-65535，单位 8 字节）。",
	"hop_by_hop":  "IPv6 Hop-by-Hop 扩展头选项列表：[{type,value}]。",

	// ---- 传输层 ----
	"handshake":   "是否发握手（TCP 三次 / SCTP 四次）；缺省 true。false 时直接从数据开始。",
	"termination": "是否发关闭流程；缺省 true。false 时数据发完即止。",
	"mss":         "TCP 最大报文段长度（536-65535）。",
	"window_size": "TCP 接收窗口大小。",
	"initial_seq": "初始序列号；0 = 自动随机。",
	"rst":         "结束前是否发 RST；false 走正常 FIN/ACK 关闭。",
	"retransmit":  "重传设置（次数/间隔），见 examples。",
	"concurrent":  "并发会话数；0/省略 = 单会话。",
	"mtu":         "最大传输单元；0 = 用接口默认。",
	"payload":     "载荷：字符串直传，或 {file_source} 从文件读。",

	// ---- 载荷与文件 ----
	"file_source": "从服务器本地文件读取载荷（绝对路径），优先于内联载荷；文件不存在则回退内联。",
	"data":        "数据内容：字符串或字节数组。",
	"body":        "报文正文（字符串）。",
	"body_b64":    "报文正文（base64 编码的二进制）。",
	"headers":     "头部键值表。",

	// ---- 通用开关/控制 ----
	"sessions":      "会话列表/会话数（随协议：列表按序下发，整数表示并行会话个数），见 examples。",
	"profile":       "预置形态名（各协议的合法取值见 action=examples&protocol=<proto>）。",
	"wire_profile":  "报文字节形态的预置名（抓包注入/畸形面），取值见 examples。",
	"wire_fault":    "注入的报文缺陷（畸形/异常位），字符串、数组或对象；取值见 examples。",
	"version":       "协议/报文版本号（含义随层，如 http 为 HTTP 版本）。",
	"events":        "事件序列：按序下发的报文/动作列表，见 examples。",
	"transport":     "传输层选择（tcp/udp）或传输参数，见 examples。",
	"scenario":      "场景名：预置的消息序列（握手/业务流程），取值见 examples。",
	"direction":     "方向：c2s（客户端到服务端）/ s2c / up / down。",
	"mode":          "模式选择，取值见 examples。",
	"method":        "请求方法，如 GET/POST（HTTP 系）。",
	"uri":           "请求路径，如 /。",
	"checksum_mode": "校验和模式：original=保留原值，recompute=按内容重算。",
	"username":      "用户名。",
	"password":      "口令/密码。",
	"auth":          "认证参数对象，见 examples。",
	"role":          "角色：client / server / relay 等，取值见 examples。",
	"connections":   "连接数/连接列表。",
	"commands":      "命令列表：按序执行的动作，项键集见 examples。",
	"messages":      "消息列表：按序下发的报文，项键集见 examples。",
	"rounds":        "轮数/重复次数。",
	"count":         "数量。",
	"banner":        "欢迎横幅文本（如 FTP/SMTP 的 220 行）。",
	// ---- DNS / HTTP（最常用，字段按本层语义写） ----
	"query_type":                 "查询类型：A/AAAA/CNAME/MX/TXT/NS/SOA 等（大写协议名）。",
	"name":                       "查询域名（如 a.com），DNS 问题段的 QNAME。",
	"query_only":                 "true = 只发查询不发响应。",
	"questions":                  "问题段列表；省略 = 由 name/query_type 生成一条。",
	"answers":                    "应答段列表（记录类型+值）；响应方向才有意义。",
	"authority":                  "权威段列表。",
	"response_ip":                "响应里应答记录的 A/AAAA 地址（省略 = 与请求目标一致）。",
	"txid":                       "事务 ID；0 或缺省 = 每包随机。",
	"edns0_enabled":              "是否带 EDNS0 OPT 记录。",
	"dnssec_ok":                  "EDNS0 的 DO 位（请求 DNSSEC 记录）。",
	"udp_payload_size":           "EDNS0 声明的 UDP 载荷大小（字节）。",
	"response_headers":           "响应头键值表。",
	"response_status_code":       "响应状态码（默认 200）。",
	"response_status_text":       "响应状态短句（如 OK）；省略按状态码推导。",
	"request_headers":            "请求头键值表。",
	"chunk_size":                 "分块传输的块大小；0 = 不分块。",
	"pipelined":                  "true = 在同一连接里连发多个请求（流水线）。",
	"request_content_encoding":   "请求体编码（如 gzip），省略 = 不编码。",
	"request_transfer_encoding":  "请求体传输编码（如 chunked）。",
	"response_content_encoding":  "响应体编码。",
	"response_transfer_encoding": "响应体传输编码。",
	"response_body":              "响应正文（字符串）。",
	"response_body_b64":          "响应正文（base64 编码的二进制）。",
	"pattern":                    "载荷模板串（如 icmp 的填充字节模式）。",
	"type":                       "类型字段（随协议：icmp 为消息类型）。",

	"sequence":         "序号。",
	"identifier":       "标识符（随协议：ICMP ID / 报文 ID）。",
	"code":             "响应码/错误码。",
	"error_code":       "错误码。",
	"response_code":    "响应码。",
	"is_response":      "true = 生成响应方向；false/省略 = 请求方向。",
	"flags":            "标志位集合（随协议）。",
	"cookie":           "Cookie / 会话令牌。",
	"command":          "单条命令。",
	"options":          "可选参数对象。",
	"timeout":          "等待超时（秒）。",
	"heartbeat":        "心跳配置（间隔/次数），见 examples。",
	"heartbeat_count":  "心跳个数。",
	"keep_alive":       "是否保持长连接；true = 不主动关闭。",
	"inner":            "内层封装配置。",
	"inner_payload":    "内层载荷内容。",
	"inner_proto":      "内层协议名。",
	"media":            "媒体信息（随协议）。",
	"frames":           "帧列表。",
	"datagrams":        "数据报列表。",
	"transactions":     "事务数/事务列表。",
	"dialog":           "对话配置。",
	"client_name":      "客户端名称/标识。",
	"protocol_version": "协议版本串。",
	"frame_max":        "最大帧尺寸。",
}

// layerFieldNotes 只放「同一字段名在不同层含义确实不同、必须按层区分」的
// 少数条目（MAC 的方向语义、vlan 的叠加语义）。层名 + 字段名双边命中，
// 优先于 commonFieldNotes。
var layerFieldNotes = map[string]map[string]string{
	"eth": {
		"src_mac": "本端 MAC。留空 = 02:00:00:00:00:01。链路径里是帧的源方向（down 帧反过来用 dst_mac）。",
		"dst_mac": "对端 MAC。留空 = 02:00:00:00:00:02；单播目标必须可路由，否则包发不出去。组播/广播目标优先按 IP 推导。",
	},
	"vlan": {
		"id":       "VLAN ID（0-4095）。写了 id 就出标签；不写 = 不打标签。多个 vlan 层按链上顺序自外向内叠加：第 1 个是外层 S-Tag（TPID 0x88A8），第 2 个是内层 C-Tag（0x8100），最多两个，第三个会被拒绝。",
		"priority": "802.1p 优先级（0-7），缺省 0；只作用于写在它那一层的标签。",
	},
	"sctp": {
		"abort":  "false（缺省）= SHUTDOWN 三路优雅关闭；true = 直接 ABORT 突断。",
		"chunks": "要发的数据块列表：{type, payload|file_source, sid, ssn, ppid, direction}，取值见 action=examples&protocol=sctp。",
	},
	// 下面这些层的同名字段语义与通用说法不同，必须按层写，否则会误导。
	"isis": {"priority": "IS-IS 路由优先级（选路用，不是 802.1p）。"},
	"ospf": {"priority": "OSPF 接口优先级（选举 DR/BDR 用，不是 802.1p）。"},
	"tcp":  {"src_port": "TCP 源端口；0 = 引擎按流自动挑选。"},
	"udp":  {"src_port": "UDP 源端口；0 = 引擎按流自动挑选。"},
}

// applyFieldNotes 把补充说明合进视图：registry 自己有 Description 的优先，
// 层专属表（layerFieldNotes）优先于通用表（commonFieldNotes），两者都只填空。
func applyFieldNotes(v layerSchemaView) layerSchemaView {
	for name, f := range v.Fields {
		if f.Description != "" {
			continue
		}
		if note, ok := layerFieldNotes[v.Name][name]; ok {
			f.Description = note
			v.Fields[name] = f
			continue
		}
		if note, ok := commonFieldNotes[name]; ok {
			f.Description = note
			v.Fields[name] = f
		}
	}
	return v
}

// buildLayerSchemaView converts a registered LayerSchema into the JSON-safe
// view. The default is copied out of the registry so callers can't mutate it.
func buildLayerSchemaView(s layers.LayerSchema) layerSchemaView {
	v := layerSchemaView{
		Name:        s.Name,
		Category:    s.Category.String(),
		DependsOn:   append([]string(nil), s.DependsOn...),
		TransportOn: append([]string(nil), s.TransportOn...),
		OptionalOn:  append([]string(nil), s.OptionalOn...),
		Fields:      make(map[string]layerFieldView, len(s.Fields)),
	}
	v = applyLayerNote(v, s)
	for _, c := range s.Constraints {
		v.Constraints = append(v.Constraints, string(c))
	}
	for k, f := range s.Fields {
		v.Fields[k] = layerFieldView{Type: f.Type, Default: f.Default, Min: f.Min, Max: f.Max, Required: f.Required, Deprecated: f.Deprecated, Description: f.Description}
	}
	return applyFieldNotes(v)
}

// withTunnelInner attaches the tunnel layer's InnerRequired layers as nested
// "inner" views, so LLM clients learn what a tunnel may carry without a
// second lookup. Layers not in the registry cannot appear (registry init
// panics on unknown InnerRequired references).
func withTunnelInner(reg *layers.Registry, s layers.LayerSchema, view layerSchemaView) layerSchemaView {
	if s.Category != layers.CategoryTunnel {
		return view
	}
	for _, inner := range s.InnerRequired {
		if is, ok := reg.Get(inner); ok {
			view.Inner = append(view.Inner, buildLayerSchemaView(is))
		}
	}
	return view
}

// buildLayerSchemaViews converts a full registry to sorted views, with tunnel
// inner-required layers attached as nested "inner" entries.
func buildLayerSchemaViews(reg *layers.Registry) []layerSchemaView {
	views := make([]layerSchemaView, 0, len(reg.List()))
	for _, name := range reg.List() {
		s, ok := reg.Get(name)
		if !ok {
			continue
		}
		views = append(views, withTunnelInner(reg, s, buildLayerSchemaView(s)))
	}
	sort.Slice(views, func(i, j int) bool { return views[i].Name < views[j].Name })
	return views
}

type queryLayersInput struct {
	Description string `json:"description" jsonschema:"必填。一句话说明本次调用的目的（将展示给最终用户），不超过 50 字。每次调用必须填写此字段。"`
	Action      string `json:"action,omitempty" jsonschema:"operation: schema (default; layer registry) | examples (verified per-protocol configs an LLM can copy verbatim)"`
	Layer       string `json:"layer,omitempty" jsonschema:"schema action: layer name to look up (e.g. ip/tcp/http). Empty = list all registered layers."`
	Proto       string `json:"protocol,omitempty" jsonschema:"examples action: protocol name (e.g. modbus/http/dns). Empty = all protocols."`
}

type queryLayersOutput struct {
	Action string      `json:"action"`
	Data   interface{} `json:"data"`
}

// configEnvelopeDoc 顶层配置契约：LLM 只看字段表学不会的骨架知识——
// layers 有序链 + flow_control 信封 + 引用示例。
type configEnvelopeDoc struct {
	Format       string   `json:"format"`
	TopLevelKeys []string `json:"top_level_keys"`
	FlowControl  string   `json:"flow_control"`
	SeeAlso      string   `json:"see_also"`
}

func (s *Server) registerLayerTools() {
	mcp.AddTool(s.mcpServer,
		&mcp.Tool{
			Name:         "flowb_query_layers",
			Description:  queryLayersDescription(),
			OutputSchema: manageOutputSchema(),
		},
		s.handleQueryLayers,
	)
}

// queryLayersDescription 是 flowb_query_layers 的完整描述。单独成函数：
// 层链的跨层规则（eth/vlan 顺序、QinQ、sctp handshake）不属于任何单层
// 字段表，只能写在这里，测试也要单独断言它们没被改掉。
func queryLayersDescription() string {
	return "Query the layer-chain layer registry + verified examples. " +
		"action=schema (default): list every layer with category, dependencies, and configurable fields with defaults; pass 'layer' for one layer's full field table. schema tells you what fields EXIST and their types/ranges/depends_on, but it carries no example values and no cross-field mutual-exclusion rules. " +
		"action=examples: verified per-protocol layer-chain configs (from the tested case corpus) — pass 'protocol' (e.g. modbus) to get copy-paste-ready configs; ALWAYS fetch examples for the target protocol before composing a new task config. The two actions are complementary, in this order: examples to copy a working shape, then schema to look up a field's type/range/default or a layer's depends_on/optional_on. " +
		"Chain rules that no single layer's field table shows: (1) eth is always the outermost layer and a vlan layer must sit directly behind it; write eth only when you need custom MACs — for a bare vlan chain start with [{eth:{}},{vlan:{id:100}},...] (a layers array that starts with vlan and has no eth is rejected: 'eth must be in the outermost run'). (2) eth MACs: leave src_mac/dst_mac unset to get the defaults (02:00:00:00:00:01 / 02:00:00:00:00:02); a protocol layer without eth (arp, dhcp, ssdp, isis) derives its own frame MACs. (3) QinQ = two vlan layers in a row where the FIRST is the outer S-Tag (TPID 0x88A8) and the SECOND is the inner C-Tag (0x8100), e.g. [{eth},{vlan:{id:100}},{vlan:{id:200}},{ip},...]; a third vlan layer is rejected. (4) sctp: handshake defaults to true; handshake=false skips INIT/INIT-ACK/COOKIE-ECHO/COOKIE-ACK and starts at DATA. " +
		"Live view of the same registry dumped to schemas/v1/generated/layers.generated.json." + autoExportNote
}

// queryLayersPayload 是 handler 的纯逻辑核（无 Server 依赖，单测直调）。
func queryLayersPayload(in queryLayersInput) (string, interface{}, error) {
	reg := layers.DefaultRegistry()
	switch in.Action {
	case "", "schema":
		var data interface{}
		if in.Layer == "" {
			data = buildLayerSchemaViews(reg)
		} else {
			schema, ok := reg.Get(in.Layer)
			if !ok {
				return "", nil, &jsonrpc.Error{
					Code:    jsonrpc.CodeInvalidParams,
					Message: fmt.Sprintf("unknown layer %q (see flowb_query_layers with no args for the full list)", in.Layer),
				}
			}
			data = withTunnelInner(reg, schema, buildLayerSchemaView(schema))
		}
		return "query_layers", data, nil
	case "examples":
		var env struct {
			Generated   int                      `json:"generated"`
			GeneratedAt int64                    `json:"generated_at"` // 语料新旧识别标记（复测回执承诺）
			Protocols   map[string][]interface{} `json:"protocols"`
		}
		if err := json.Unmarshal(layerExamplesJSON, &env); err != nil {
			return "", nil, fmt.Errorf("embedded examples corrupt: %w", err)
		}
		envelope := configEnvelopeDoc{
			Format:       `{"layers":[{outermost}...{innermost}],"flow_control":{"type":"flows","value":N}}`,
			TopLevelKeys: []string{"layers", "flow_control"},
			FlowControl:  "flows=N 生成 N 条并发流（N>1 时包级交织，断言请用聚合视角）；省略 = 单流。flows>1 时四元组必须有变化字段（静态地址/端口 + flows>1 会被拒绝）：把 ip.src、udp/tcp 的 src_port 等写成动态对象，如 {\"strategy\":\"rand\",\"range\":[\"10.0.1.1\",\"10.0.5.254\"]} 或 {\"strategy\":\"inc\",\"range\":[10000,65500]}——先查 action=schema 看字段是否支持 strategy",
			SeeAlso:      "action=examples&protocol=<proto> 取该协议已验证配置；unknown field 会被严格拒绝",
		}
		if in.Proto != "" {
			exs, ok := env.Protocols[in.Proto]
			if !ok || len(exs) == 0 {
				return "", nil, &jsonrpc.Error{
					Code:    jsonrpc.CodeInvalidParams,
					Message: fmt.Sprintf("no verified examples for protocol %q (action=examples with no protocol lists all)", in.Proto),
				}
			}
			return "examples", map[string]interface{}{"envelope": envelope, "protocol": in.Proto, "examples": exs}, nil
		}
		return "examples", map[string]interface{}{"envelope": envelope, "generated": env.Generated, "generated_at": env.GeneratedAt, "protocols": env.Protocols}, nil
	default:
		return "", nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: fmt.Sprintf("invalid action %q (schema | examples)", in.Action),
		}
	}
}

func (s *Server) handleQueryLayers(ctx context.Context, req *mcp.CallToolRequest, in queryLayersInput) (*mcp.CallToolResult, queryLayersOutput, error) {
	start := time.Now()
	action, data, err := queryLayersPayload(in)
	if err != nil {
		s.auditLog(req, "flowb_query_layers", time.Since(start), "error", err.Error())
		return nil, queryLayersOutput{}, err
	}
	raw, err := json.Marshal(data)
	if err != nil {
		s.auditLog(req, "flowb_query_layers", time.Since(start), "error", err.Error())
		return nil, queryLayersOutput{}, err
	}
	s.auditLog(req, "flowb_query_layers", time.Since(start), "success", "")
	// rawData round-trips the marshaled view through interface{}: the SDK
	// marshals the output struct itself, and a json.RawMessage would be
	// re-encoded as base64. interface{} preserves the JSON payload.
	// schema/examples with no layer/protocol filter dump the whole
	// registry (~MB) — above the inline threshold the payload becomes a
	// server-managed export with a download link (user ruling 2026-10-03).
	return nil, queryLayersOutput{Action: action, Data: rawData(s.maybeExport("query_layers_"+action, raw))}, nil
}
