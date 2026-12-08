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
	Name        string                    `json:"name"`
	Category    string                    `json:"category"`
	DependsOn   []string                  `json:"depends_on,omitempty"`
	TransportOn []string                  `json:"transport_on,omitempty"`
	OptionalOn  []string                  `json:"optional_on,omitempty"`
	Constraints []string                  `json:"constraints,omitempty"`
	Fields      map[string]layerFieldView `json:"fields"`
	Inner       []layerSchemaView         `json:"inner,omitempty"` // CategoryTunnel only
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
	for _, c := range s.Constraints {
		v.Constraints = append(v.Constraints, string(c))
	}
	for k, f := range s.Fields {
		v.Fields[k] = layerFieldView{Type: f.Type, Default: f.Default, Min: f.Min, Max: f.Max, Required: f.Required, Deprecated: f.Deprecated, Description: f.Description}
	}
	return v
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
	Action string `json:"action,omitempty" jsonschema:"operation: schema (default; layer registry) | examples (verified per-protocol configs an LLM can copy verbatim)"`
	Layer  string `json:"layer,omitempty" jsonschema:"schema action: layer name to look up (e.g. ip/tcp/http). Empty = list all registered layers."`
	Proto  string `json:"protocol,omitempty" jsonschema:"examples action: protocol name (e.g. modbus/http/dns). Empty = all protocols."`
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
			Name: "flowb_query_layers",
			Description: queryLayersDescription(),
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
