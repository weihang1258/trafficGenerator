package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/trafficgen/trafficgen/internal/api/rest"
)

// outputConfigInput mirrors rest.OutputConfigRequest for tool input, plus
// Ports for auto-creating the port group (MCP-layer only: resolved to a
// port_group_id before forwarding, so REST/schema/engine never see it).
type outputConfigInput struct {
	PortGroupID string          `json:"port_group_id,omitempty" jsonschema:"existing port group id (for output_type=port_group or both). Mutually exclusive with ports — give one, not both."`
	PcapPath    string          `json:"pcap_path,omitempty" jsonschema:"pcap file path (required for output_type=pcap; optional for output_type=both — a shadow path is generated when omitted)"`
	Interface2  string          `json:"interface2,omitempty" jsonschema:"second interface for dual-port replay (port_group/pcap only — not valid with both; may combine with port_group_id or ports)"`
	Ports       []portGroupPort `json:"ports,omitempty" jsonschema:"auto-create the port group from full group params [{interface, weight}] — same shape as flowb_manage_port_groups create. Multi-NIC with weights supported; idempotent (same interfaces+weights reuse the existing group, order-insensitive). Mutually exclusive with port_group_id — give one, not both. Only for output_type=port_group or both."`
}

// resolveOutputConfigPorts implements output_config.ports auto-create: it
// calls the same PortGroupHandler.Create path as flowb_manage_port_groups
// (same sort+hash+lookup, so a manually created group with the same
// ports+weights is reused — there is no separate auto-created kind), then
// digests the input in place (PortGroupID set, Ports cleared) so everything
// downstream sees the classic shape. Returns the group id and whether it was
// an idempotent reuse. A nil/omitted Ports is a no-op; each violation is an
// InvalidParams error and creates nothing.
func (s *Server) resolveOutputConfigPorts(ctx context.Context, outputType string, oc *outputConfigInput) (string, bool, error) {
	if oc == nil || oc.Ports == nil {
		return "", false, nil
	}
	if len(oc.Ports) == 0 {
		return "", false, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "output_config.ports must not be empty"}
	}
	if oc.PortGroupID != "" {
		return "", false, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "output_config.ports and port_group_id are mutually exclusive (give one)"}
	}
	if outputType != "port_group" && outputType != "both" {
		return "", false, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "output_config.ports requires output_type=port_group or both"}
	}
	for i := range oc.Ports {
		if oc.Ports[i].Interface == "" {
			return "", false, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("output_config.ports[%d].interface is required", i)}
		}
	}
	body := mustMarshal(map[string]interface{}{"ports": toRestPorts(oc.Ports)})
	resp, err := s.callHandler(ctx, body, "", nil, rest.NewPortGroupHandler(s.db).Create)
	if err != nil {
		return "", false, err
	}
	var created struct {
		ID      string `json:"id"`
		Message string `json:"message,omitempty"`
	}
	if uerr := json.Unmarshal(resp.Data, &created); uerr != nil {
		return "", false, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: fmt.Sprintf("port group auto-create returned unparseable data: %s", string(resp.Data))}
	}
	if created.ID == "" {
		return "", false, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: fmt.Sprintf("port group auto-create returned empty id: %s", string(resp.Data))}
	}
	oc.PortGroupID = created.ID
	oc.Ports = nil
	// Reuse is reported inside data.message ("port group already exists",
	// rest/port_group_handler.go), not in the envelope message ("success").
	return created.ID, created.Message == "port group already exists", nil
}

// toRestPorts re-encodes MCP ports into rest.PortConfig so the auto-create
// body hashes byte-identically to a manual flowb_manage_port_groups create:
// portGroupPort.Weight has `json:",omitempty"` (weight 0 drops the key),
// PortConfig.Weight has none (always present) — mixing the two shapes would
// fork the hash space (same logical group, different port_group_<hash8>).
// Zero/negative weights are normalized to the default 1 here as well, so
// even a future direct-PortConfig caller can't reintroduce the fork — but
// the authoritative normalization lives in PortGroupHandler.Create (single
// funnel for every entry path); this is belt-and-braces for hash equality.
func toRestPorts(ports []portGroupPort) []rest.PortConfig {
	out := make([]rest.PortConfig, len(ports))
	for i, p := range ports {
		w := p.Weight
		if w <= 0 {
			w = 1
		}
		out[i] = rest.PortConfig{Interface: p.Interface, Weight: w}
	}
	return out
}

type manageTasksInput struct {
	Description string   `json:"description" jsonschema:"必填。一句话说明本次调用的目的（将展示给最终用户），不超过 50 字。每次调用必须填写此字段。"`
	Action      string   `json:"action" jsonschema:"operation: create|create_batch|list|get|start|stop|delete|history"`
	ID          string   `json:"id,omitempty" jsonschema:"task id (for get/start/stop/delete)"`
	Name        string   `json:"name,omitempty" jsonschema:"task name (for create/create_batch)（与 flowb_generate_traffic 的 task_name 等价，两个键都接受；同时给且不一致会被拒绝）"`
	TaskName    string   `json:"task_name,omitempty" jsonschema:"name 的别名（等价；同时给且不一致会被拒绝）"`
	StrategyIDs []string `json:"strategy_ids,omitempty" jsonschema:"strategy ids (for create)"`
	// D-ROBUST-1（BUG-07②③）：描述文本不得含内嵌双引号——reflect.StructTag
	// 在首个内嵌引号处截断（B17 回归，go vet mcp 可查）；内容按 batch.json
	// 真实形状：type=协议名或 replay（无 synth/protocol 键）。
	Batch        map[string]interface{} `json:"batch,omitempty" jsonschema:"batch spec (create_batch). 形状 = {classes:[{id,type,config,flow_count,bps,group_id,replay}],global:{duration_seconds}}。每个 class 必填 id 与 type；type 填协议名（如 udp/tcp/modbus，config 为层链对象，可省略=全默认）或 replay；type=replay 时必填 replay 对象（键：pcap_asset_id 资产id；speed 对象 mode=original|multiplier|bps 配 bps=1000 或 multiplier=2；direction=c2s|s2c|dual；checksum_mode=recompute）——缺失即报 required。可选 class 键：flow_count（包复制条数，可省略=1）、bps（限速）、group_id（同值类绑定同一 PacketWorker 保证跨流顺序）、tuples（四元组池——逐流有别的正解：src_ip/dst_ip/src_port/dst_port 任一写策略对象即逐流变化，如 src_port:{strategy:inc,range:[30000,30002]} 配 flow_count:3 = 3 条流源端口各异；全 fixed = N 条同参流）。多模板组合：一个 class 一种流，多种流写多个 class（同任务合跑）。global 可选键 duration_seconds（整批时长上限）。完整字段见 schemas/v1/batch.json，示例：{classes:[{id:t1,type:udp,config:{layers:[{ip:{src:10.0.0.1,dst:20.0.0.1}},{udp:{dst_port:53}}]},flow_count:5,tuples:{src_port:{strategy:inc,range:[30000,30004]}}}]}. 注意：批量分项 config 内不支持动态对象（逐流变化一律写 tuples）——动态对象建单即拒并提示。"`
	OutputType   string                 `json:"output_type,omitempty" jsonschema:"output type: port_group, pcap, or both (both sends to the port group AND mirrors to a shadow pcap — wire target via port_group_id or ports, pcap_path optional and auto-generated when omitted; not valid with interface2) (for create/create_batch). Tip: output_config.ports auto-creates the port group (full params, idempotent) instead of passing port_group_id"`
	OutputConfig *outputConfigInput     `json:"output_config,omitempty" jsonschema:"output configuration (for create/create_batch)"`
	FlowControl  *flowControlInput      `json:"flow_control,omitempty" jsonschema:"optional task-level flow control (for create). type=flows|bps|time|packets with value>0: flows caps total flows across all strategies of this task; bps = RATE QUOTA when combined with a deadline (budget = bps x duration; a generation-side in-flight window keeps queues near-empty so the deadline terminates fast with the rate honored to the last byte — nothing is dropped); time = seconds deadline — runs at FULL SPEED unless a strategy sets bps (the composition 'strategy bps + task time' is how you pace a duration run; first reached wins); packets = stop after N total packets across all strategies (first ceiling reached wins; strategy-level limits stay in force; packets must be a whole number)"`
	Page         int                    `json:"page,omitempty" jsonschema:"page number for list/history; pagination is optional — omit page/size for the FULL result"`
	Size         int                    `json:"size,omitempty" jsonschema:"omit page/size (or size=0) → FULL result; give size to cap a page (max 100) and page to navigate — full pulls are safe, over 64 KB auto-exports to a file with a download link"`
	Status       string                 `json:"status,omitempty" jsonschema:"status filter for list/history"`
	NamePrefix   string                 `json:"name_prefix,omitempty" jsonschema:"name prefix filter for list — returns only tasks whose name starts with this literal string (LIKE metacharacters escaped); use it to retrieve your own tasks by naming convention instead of pulling the whole library"`
	SortBy       string                 `json:"sort_by,omitempty" jsonschema:"sort column: created_at|updated_at|name|status|progress"`
	SortOrder    string                 `json:"sort_order,omitempty" jsonschema:"ascending|descending (default descending)"`
	StartTime    int64                  `json:"start_time,omitempty" jsonschema:"history filter: unix seconds"`
	OutputPath   string                 `json:"output_path,omitempty" jsonschema:"optional — force the FULL result into a file instead of returning it inline (large lists, extracts, stream bodies); the response becomes a small receipt {written_to, bytes, export_id, download_url}. Remote (HTTP): give just a file name like 'flows.json' — the server stores it and the receipt carries a ready download_url. Local (stdio): give an absolute path on this host. Without output_path, responses above 64 KB are auto-exported the same way, so huge results never flood the conversation"`
	EndTime      int64                  `json:"end_time,omitempty" jsonschema:"history filter: unix seconds"`
}

// taskName resolves the task name from both spellings; giving both with
// different values is rejected instead of silently picking one.
func (in manageTasksInput) taskName() (string, error) {
	switch {
	case in.Name != "" && in.TaskName != "" && in.Name != in.TaskName:
		return "", &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: fmt.Sprintf("name %q and task_name %q differ — give only one", in.Name, in.TaskName),
		}
	case in.Name != "":
		return in.Name, nil
	default:
		return in.TaskName, nil
	}
}

type manageTasksOutput struct {
	Action string      `json:"action"`
	Data   interface{} `json:"data"`
}

func (s *Server) registerTaskTools() {
	mcp.AddTool(s.mcpServer,
		&mcp.Tool{
			Name:         "flowb_manage_tasks",
			Description:  "Manage traffic tasks: create/create_batch/list/get/start/stop/delete/history. Use the 'action' field to select the operation. create_batch creates the task and starts it automatically (status=running) — no separate start is needed. If an identical batch (same batch spec + output_config) is already pending or running, create_batch returns that task (same id, message task already exists) instead of creating a duplicate. To run a finished batch again, call action=start on its id (it resubmits the stored batch); calling start while it is already pending or running is rejected because the task is still active. Single create stays pending until you start it. Task responses carry the pcap artifact reference: download_url plus download_howto (HTTP) or output_config.pcap_path (stdio), and pcap_asset_id once auto-registered.",
			OutputSchema: manageOutputSchema(),
		},
		s.handleManageTasks,
	)
}

func (s *Server) handleManageTasks(ctx context.Context, req *mcp.CallToolRequest, in manageTasksInput) (*mcp.CallToolResult, manageTasksOutput, error) {
	start := time.Now()
	// MCP's TaskHandler must NOT register engine callbacks -- the REST server
	// owns those (OnTaskComplete/OnTaskFailed/OnOutputError/OnProgress) so
	// WebSocket push and DB status updates continue to flow through the REST
	// path. MCP just invokes handler methods directly.
	h := rest.NewTaskHandlerWithCallbacks(s.db, s.engine, nil, false)

	var resp *backendResponse
	var err error

	switch in.Action {
	case "create":
		if _, _, rerr := s.resolveOutputConfigPorts(ctx, in.OutputType, in.OutputConfig); rerr != nil {
			s.auditLog(req, "flowb_manage_tasks", time.Since(start), "error", "resolve ports: "+rerr.Error())
			return nil, manageTasksOutput{}, rerr
		}
		name, nerr := in.taskName()
		if nerr != nil {
			return nil, manageTasksOutput{}, nerr
		}
		body := mustMarshal(map[string]interface{}{
			"name":          name,
			"strategy_ids":  in.StrategyIDs,
			"output_type":   in.OutputType,
			"output_config": in.OutputConfig,
			"flow_control":  in.FlowControl,
		})
		resp, err = s.callHandler(ctx, body, "", nil, h.Create)
	case "create_batch":
		if _, _, rerr := s.resolveOutputConfigPorts(ctx, in.OutputType, in.OutputConfig); rerr != nil {
			s.auditLog(req, "flowb_manage_tasks", time.Since(start), "error", "resolve ports: "+rerr.Error())
			return nil, manageTasksOutput{}, rerr
		}
		name, nerr := in.taskName()
		if nerr != nil {
			return nil, manageTasksOutput{}, nerr
		}
		body := mustMarshal(map[string]interface{}{
			"name":          name,
			"batch":         in.Batch,
			"output_type":   in.OutputType,
			"output_config": in.OutputConfig,
		})
		resp, err = s.callHandler(ctx, body, "", nil, h.CreateBatch)
	case "list":
		q := buildQuery(map[string]string{
			"page":        fmt.Sprintf("%d", in.Page),
			"size":        fmt.Sprintf("%d", in.Size),
			"status":      in.Status,
			"name_prefix": in.NamePrefix,
			"sort_by":     in.SortBy,
			"sort_order":  in.SortOrder,
		})
		resp, err = s.callHandler(ctx, nil, "", q, h.List)
	case "get":
		resp, err = s.callHandler(ctx, nil, in.ID, nil, h.Get)
	case "start":
		resp, err = s.callHandler(ctx, nil, in.ID, nil, h.Start)
	case "stop":
		resp, err = s.callHandler(ctx, nil, in.ID, nil, h.Stop)
	case "delete":
		resp, err = s.callHandler(ctx, nil, in.ID, nil, h.Delete)
	case "history":
		// 时间过滤是可选的：只有调用方真给了才发送。此前无条件用 %d 拼出
		// "start_time=0&end_time=0"，REST 会把它们当成真实边界（created_at
		// <= 1970-01-01），于是不传时间的历史查询永远返回空表。
		q := buildQuery(map[string]string{
			"page":       fmt.Sprintf("%d", in.Page),
			"size":       fmt.Sprintf("%d", in.Size),
			"status":     in.Status,
			"sort_by":    in.SortBy,
			"sort_order": in.SortOrder,
		})
		// page/size 的 0 是有效哨兵（0 = 全量），时间不是——0 只是缺省零值。
		if in.StartTime > 0 {
			q.Set("start_time", strconv.FormatInt(in.StartTime, 10))
		}
		if in.EndTime > 0 {
			q.Set("end_time", strconv.FormatInt(in.EndTime, 10))
		}
		resp, err = s.callHandler(ctx, nil, "", q, h.History)
	default:
		s.auditLog(req, "flowb_manage_tasks", time.Since(start), "error", "invalid action")
		return nil, manageTasksOutput{}, &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: fmt.Sprintf("invalid action %q (want create|create_batch|list|get|start|stop|delete|history)", in.Action),
		}
	}

	duration := time.Since(start)
	if err != nil {
		s.auditLog(req, "flowb_manage_tasks", duration, "error", err.Error())
		return nil, manageTasksOutput{}, err
	}

	s.auditLog(req, "flowb_manage_tasks", duration, "success", "")
	if in.OutputPath != "" {
		written, werr := s.applyOutputPath(ctx, in.OutputPath, resp.Data)
		if werr != nil {
			return nil, manageTasksOutput{}, werr
		}
		resp.Data = written
	}
	return nil, manageTasksOutput{Action: in.Action, Data: taskDataForTransport(ctx, s.maybeExport(in.Action, resp.Data))}, nil
}
