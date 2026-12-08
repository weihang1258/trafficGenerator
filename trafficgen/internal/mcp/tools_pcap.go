package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/trafficgen/trafficgen/internal/api/rest"
)

// pcapToolDescription is the flowb_manage_pcaps tool description (单一来
// 源：注册与 parse_desc_test 一致性锁共用，13.13 同款纪律).
const pcapToolDescription = "Manage PCAP assets and drill from flows down to packet bytes. Task-generated pcaps auto-register here (files up to 64MB; get_task_progress returns pcap_asset_id) — analysis needs no extra steps. Actions (required args in braces): list {} (assets) | get {id} | delete {id} (receipt echoes {id, deleted:true}) | import {file_path} (MUST be an absolute path on the server; when a task's auto-register failed, its pcap_asset_note already carries the exact absolute path to import — there is no need to guess the server root) | list_flows {id} (per-flow stats: counts, flags, vlan/encap (VLAN ids are displayed but do NOT split flows — bucketing is by 5-tuple, so one tuple with two VLAN ids is ONE flow and VlanIDOuter/Inner come from a sample packet; separate them with the search flow_filter), per-direction payload+body sha256 and 128B preview, pairing, icmp/sctp aggregates, typed L7 detail (http transactions/headers, dns txid+answers, tls certs, dhcp/dhcpv6/tftp/ntp/snmp/radius/ssdp/syslog/stun/coap/kerberos/rip/cflow/someip/megaco/bacnet/fins/ldp/ike/ike_nat_t messages, smtp/pop3/imap/rtsp/sip/ssh/ldap/socks5/doip/stratum/gnutella/xmpp/vnc/rtmp/h323/pptp/rdp/vmess/shadowsocks/grpc/bgp/modbus/redis/mysql/postgresql/iec104/dnp3/smb/nfs/hl7/opcua/amqp/cql/tds/thrift/mongodb/pcep/ntlm/spnego/nmea/gbt32960/jt808/jt809/jtt905/moxa/dameng/tns/drda/enip/s7/mms/ams/openwire handshakes, ftp-pasv/sip-sdp/rtsp-transport cross-flow links), human-readable first_time/last_time — spot the suspicious flow) | get_flow {id, flow_id} | list_packets {id, flow_id} (packets of ONE flow — flow_id is REQUIRED; calling it with only id errors flow_id is required. Get flow ids from list_flows {id} first, or skip ID enumeration entirely with list_packets_by_asset {id}) | list_packets_by_asset {id} | get_packet {id, packet_id} (full header fields, incl. icmpv6, icmp-embedded original headers, and self-decoded dns layer for UDP/53) | get_packet_payload {id, packet_id} (raw bytes, base64) | get_stream {id, flow_id, direction:'c2s'|'s2c', offset?, limit?} (reassembled stream bytes) | get_body {id, flow_id, direction} (HTTP bodies) | search {id, filters:{flow_filter:{DstPort:80}, payload:{Contains:'GET /',Encoding:'ascii'}, limit:20}} | match_preview {id, matcher:{Protocol:'tcp',DstPort:80}} | extract {id, extract_rules:{packet_ids:[..], fields:['src_ip','tcp_flags']}} | extract_bulk {id, flow_id?, extract_rules:{fields:[..]}} (WHOLE flow or WHOLE asset — no packet_ids needed; auto-exports with total) | extract_streams {id, flow_id?} (reassembled stream text for one flow or every flow; auto-exports) | download {id} (file_path locally, unauthenticated download_url over HTTP) | reparse {id}. Flow stats cannot show malformed payloads — when a flow looks wrong ALWAYS continue to list_packets → get_packet → get_stream within this same tool; for WHOLE-flow or WHOLE-asset pulls skip ID enumeration entirely — extract_bulk / extract_streams"

// managePcapsInput covers the 17 PCAP actions. Fields are action-specific;
// only `action` is always required. The LLM fills in whichever fields the
// chosen action needs (documented per-field below).
type managePcapsInput struct {
	Description  string                 `json:"description" jsonschema:"必填。一句话说明本次调用的目的（将展示给最终用户），不超过 50 字。每次调用必须填写此字段。"`
	Action       string                 `json:"action" jsonschema:"operation — packet-level inspection ladder (spot the flow, then drill to bytes): list (assets) | list_flows (per-flow stats: counts, flags, vlan/encap, per-direction payload+body sha256+preview, pairing, icmp/sctp aggregates, typed L7 detail, readable first_time/last_time — find the suspicious flow) | list_packets (packets of one flow with per-packet header fields ip_id/ttl/dscp/ecn/tcp seq-ack-flags-window/udp_len/icmp type-code-id-seq/payload_len, needs flow_id; page with page/size) | list_packets_by_asset | get_packet (full header fields of one packet incl. icmpv6 + icmp-embedded headers + self-decoded dns layer, needs packet_id) | get_packet_payload (raw bytes of one packet, needs packet_id) | get_stream (reassembled byte stream, needs flow_id + direction c2s|s2c, optional offset/limit) | get_body (like get_stream) | get_flow | search | match_preview | extract (batch fields for the given packet_ids) | extract_bulk {id, flow_id?, extract_rules:{fields:[..]}} (WHOLE flow or WHOLE asset — no packet_ids needed; big results auto-export with total) | extract_streams {id, flow_id?} (reassembled stream text for one flow or every flow; auto-exports too) | import | get | delete | reparse | download"`
	ID           string                 `json:"id,omitempty" jsonschema:"asset id (required for all actions except import/list)"`
	AssetID      string                 `json:"asset_id,omitempty" jsonschema:"alias for id — tasks return the product as 'pcap_asset_id', so both spellings are accepted here; prefer id"`
	FilePath     string                 `json:"file_path,omitempty" jsonschema:"absolute server-side file path (import only); over HTTP this tool's description carries the concrete upload URL for remote clients"`
	FlowID       string                 `json:"flow_id,omitempty" jsonschema:"flow id (get_flow/list_packets/get_stream/get_body)"`
	PacketID     string                 `json:"packet_id,omitempty" jsonschema:"packet id (get_packet/get_packet_payload)"`
	Scope        string                 `json:"scope,omitempty" jsonschema:"get_packet_payload: 'frame' returns the FULL frame bytes (Ethernet+IP+L4+payload) — use this for 'export the complete bytes of a flow'; default (omitted) returns just the L7 payload"`
	Direction    string                 `json:"direction,omitempty" jsonschema:"stream direction: c2s|s2c (get_stream/get_body). get_body 返回原始 L7 载荷（HTTP chunked 分块帧原样保留，C2SBodyHash 与之一致——不做去分块）"`
	// 指针：缺省（nil）与显式 0/负数必须分得开。此前是 int64 + `>0 才转发`，
	// 于是 offset=-1、limit=0 被静默丢掉，REST 返回整条流——调用方要求
	// "从 -1 开始读"拿到的是从头读，还以为读对了。现在原样转发，由 REST
	// 的 400 报错（那里对非法 offset/limit 有明确校验）。
	Offset       *int64                 `json:"offset,omitempty" jsonschema:"byte offset within stream (get_stream, optional; >=0, offset==length reads empty)"`
	Limit        *int64                 `json:"limit,omitempty" jsonschema:"byte length to read (get_stream, optional; must be >0 when given)"`
	Filters      map[string]interface{} `json:"filters,omitempty" jsonschema:"search filter object — keys bind by EXACT spelling (snake_case like src_ip is silently ignored and becomes a wildcard): {flow_filter:{Protocol:'tcp|udp|icmp|arp', SrcIP, DstIP, SrcPort, DstPort, L7Type, L7Method, L7Host, L7QueryName}, packet_filter:{Direction:'c2s|s2c', TimeStartUs, TimeEndUs, L4Protocol, AnomalyFlag:'truncated|oversize|undersize'}, payload:{Contains:'text or hex-decoded via Encoding', Encoding:'ascii|hex'}, scope:'reassembled|packet', limit, offset}. Every flow_filter field above is matched case-insensitively for the L7 ones (L7Method/L7Host/L7QueryName) and ANDed when several are given. scope selects the payload space: 'reassembled' (default) searches the reassembled TCP streams; 'packet' narrows by packet_filter instead of the stream index (per-packet payloads are not indexed yet, so combining scope=packet with payload returns an explicit error rather than silently falling back). L7Method/L7Host/L7QueryName only have values on flows the parser identified (HTTP method+host, TLS SNI, DNS query name) — on other flows they match nothing. — real example: {'flow_filter':{'DstPort':80,'L7Method':'GET'},'payload':{'Contains':'GET /admin','Encoding':'ascii'},'limit':20}"`
	ExtractRules map[string]interface{} `json:"extract_rules,omitempty" jsonschema:"extract request — REQUIRES packet_ids from a prior list_packets (get them first); real example: {'packet_ids':['<id1>','<id2>'],'fields':['src_ip','dst_port','tcp_flags']} (max 500 packet_ids); fields are layer field names: src_ip, dst_ip, src_port, dst_port, seq, ack, tcp_flags, payload_len, window, ttl, protocol, ip_id, dscp, ecn, direction(c2s/s2c), icmp id/seq, embedded_* (icmp-embedded headers) — matching is case-sensitive snake_case: wrong case (SrcIP) and typos (no_such_field) are treated identically, all reported back in the response's unknown_fields array; use get_packet first to see available fields"`
	Matcher      map[string]interface{} `json:"matcher,omitempty" jsonschema:"match_preview flow matcher: {Protocol:'tcp|udp|icmp|arp|any', SrcIP:'exact or CIDR', SrcPort, DstIP, DstPort} — 0/empty = any; real example: {'Protocol':'tcp','DstPort':80}"`
	Force        bool                   `json:"force,omitempty" jsonschema:"force delete even if referenced (delete)"`
	Page         int                    `json:"page,omitempty" jsonschema:"page number (list/list_flows/list_packets); pagination is optional — omit page/size for the FULL result"`
	Size         int                    `json:"size,omitempty" jsonschema:"omit page/size (or size=0) → FULL result, and the response's size field then reports the actual row count (never the 0 sentinel); give size to cap a page (assets max 200, flows/packets max 500, bigger values clamp to the cap) and page to navigate — full pulls are safe, over 64 KB auto-exports to a file with a download link. A page past the end is an empty items array, never an error; a non-numeric size falls back to the endpoint default instead of pulling everything"`
	Status       string                 `json:"status,omitempty" jsonschema:"filter by asset status (list)"`
	OutputPath   string                 `json:"output_path,omitempty" jsonschema:"optional — force the FULL result into a file instead of returning it inline (large lists, extracts, stream bodies); the response becomes a small receipt {written_to, bytes, export_id, download_url}. Remote (HTTP): give just a file name like 'flows.json' — the server stores it and the receipt carries a ready download_url. Local (stdio): give an absolute path on this host. Without output_path, responses above 64 KB are auto-exported the same way, so huge results never flood the conversation"`
}

type managePcapsOutput struct {
	Action string      `json:"action"`
	Data   interface{} `json:"data"`
}

func (s *Server) registerPcapTools() {
	mcp.AddTool(s.mcpServer,
		&mcp.Tool{
			Name:         "flowb_manage_pcaps",
			Description:  pcapToolDescription,
			OutputSchema: manageOutputSchema(),
		},
		s.handleManagePcaps,
	)
}

// validateFlowScopedInput rejects flow-scoped actions without a flow_id, and
// the message names both ways forward: the packer-side error alone ("flow_id is
// required") told clients nothing about how to get one (客户端复测问题 ②).
func validateFlowScopedInput(in managePcapsInput) error {
	switch in.Action {
	case "get_flow", "list_packets", "get_stream", "get_body":
		if in.FlowID == "" {
			return &jsonrpc.Error{
				Code: jsonrpc.CodeInvalidParams,
				Message: "flow_id is required for action " + in.Action +
					" — call list_flows with this asset id first to get a flow id, or use list_packets_by_asset with the same id to get every packet without picking a flow",
			}
		}
	}
	return nil
}

func (s *Server) handleManagePcaps(ctx context.Context, req *mcp.CallToolRequest, in managePcapsInput) (*mcp.CallToolResult, managePcapsOutput, error) {
	start := time.Now()
	// ID pre-validation: actions other than import/list require an asset ID.
	// Validating here gives a clean InvalidParams error before we construct a
	// handler and hit the DB, and before per-action code has to repeat the
	// check. (Pre-fix, several actions passed an empty :id to the REST handler
	// which 404'd with a less helpful "record not found" message.)
	// asset_id → id 归一：任务返回字段叫 pcap_asset_id，LLM 顺手传
	// asset_id 是高频拼写，收作别名而不是报错（P2-④）。
	if in.ID == "" && in.AssetID != "" {
		in.ID = in.AssetID
	}
	switch in.Action {
	case "import", "list":
		// no ID required
	default:
		if in.ID == "" {
			s.auditLog(req, "flowb_manage_pcaps", 0, "error", "missing id for action="+in.Action)
			return nil, managePcapsOutput{}, &jsonrpc.Error{
				Code:    jsonrpc.CodeInvalidParams,
				Message: "id is required for action " + in.Action,
			}
		}
	}
	// FlowID pre-validation for flow-scoped actions.
	if err := validateFlowScopedInput(in); err != nil {
		s.auditLog(req, "flowb_manage_pcaps", 0, "error", "missing flow_id for action="+in.Action)
		return nil, managePcapsOutput{}, err
	}
	// PacketID pre-validation for packet-scoped actions.
	switch in.Action {
	case "get_packet", "get_packet_payload":
		if in.PacketID == "" {
			s.auditLog(req, "flowb_manage_pcaps", 0, "error", "missing packet_id for action="+in.Action)
			return nil, managePcapsOutput{}, &jsonrpc.Error{
				Code:    jsonrpc.CodeInvalidParams,
				Message: "packet_id is required for action " + in.Action,
			}
		}
	}

	h := rest.NewPcapHandler(s.db, "")

	var resp *backendResponse
	var err error

	switch in.Action {
	case "import":
		resp, err = s.handlePcapImport(ctx, h, in)
	case "list":
		q := buildPcapListQuery(in)
		resp, err = s.callHandler(ctx, nil, "", q, h.List)
	case "get":
		resp, err = s.callHandler(ctx, nil, in.ID, nil, h.Get)
	case "delete":
		q := url.Values{}
		if in.Force {
			q.Set("force", "true")
		}
		resp, err = s.callHandler(ctx, nil, in.ID, q, h.Delete)
	case "list_flows":
		q := buildPcapPageQuery(in, 50)
		resp, err = s.callHandler(ctx, nil, in.ID, q, h.ListFlows)
	case "get_flow":
		resp, err = s.callHandlerWithParams(ctx, nil, gin.Params{{Key: "id", Value: in.ID}, {Key: "fid", Value: in.FlowID}}, nil, h.GetFlow)
	case "list_packets":
		q := buildPcapPageQuery(in, 50)
		resp, err = s.callHandlerWithParams(ctx, nil, gin.Params{{Key: "id", Value: in.ID}, {Key: "fid", Value: in.FlowID}}, q, h.ListPackets)
	case "list_packets_by_asset":
		q := buildPcapPageQuery(in, 50)
		resp, err = s.callHandler(ctx, nil, in.ID, q, h.ListPacketsByAsset)
	case "get_packet":
		resp, err = s.callHandlerWithParams(ctx, nil, gin.Params{{Key: "id", Value: in.ID}, {Key: "pid", Value: in.PacketID}}, nil, h.GetPacket)
	case "get_packet_payload":
		q := url.Values{}
		if in.Scope != "" {
			q.Set("scope", in.Scope)
		}
		resp, err = s.handlePcapBinary(ctx, in.ID, in.PacketID, q, h.GetPacketPayload)
	case "get_stream":
		resp, err = s.handlePcapStreamBinary(ctx, in.ID, in.FlowID, in, h.GetStream)
	case "get_body":
		resp, err = s.handlePcapBodyBinary(ctx, in.ID, in.FlowID, in, h.GetBody)
	case "search":
		body := mustMarshal(in.Filters)
		resp, err = s.callHandler(ctx, body, in.ID, nil, h.Search)
	case "match_preview":
		body := mustMarshal(in.Matcher)
		resp, err = s.callHandler(ctx, body, in.ID, nil, h.MatchPreview)
	case "extract":
		body := mustMarshal(in.ExtractRules)
		resp, err = s.callHandler(ctx, body, in.ID, nil, h.Extract)
	case "extract_bulk":
		// 全量提取（用户需求 2026-10-05）：flow_id 给定=该流全部包；省略=资
		// 产全部包（REST 侧有上限保护）。不需要先 list_packets 枚举 ID。
		var fields interface{}
		if in.ExtractRules != nil {
			fields = in.ExtractRules["fields"]
		}
		body := mustMarshal(map[string]interface{}{"flow_id": in.FlowID, "fields": fields})
		resp, err = s.callHandler(ctx, body, in.ID, nil, h.ExtractBulk)
	case "extract_streams":
		// 流文本全量提取：flow_id 给定=该流双向；省略=资产全部流。超 64KB
		// 自动转导出文件并回下载链接（统一出口规则）。
		body := mustMarshal(map[string]interface{}{"flow_id": in.FlowID})
		resp, err = s.callHandler(ctx, body, in.ID, nil, h.ExtractStreams)
	case "download":
		resp, err = s.handlePcapDownload(ctx, h, in.ID)
	case "reparse":
		resp, err = s.callHandler(ctx, nil, in.ID, nil, h.Reparse)
	default:
		s.auditLog(req, "flowb_manage_pcaps", time.Since(start), "error", "invalid action")
		return nil, managePcapsOutput{}, &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: fmt.Sprintf("invalid action %q", in.Action),
		}
	}

	duration := time.Since(start)
	if err != nil {
		s.auditLog(req, "flowb_manage_pcaps", duration, "error", err.Error())
		return nil, managePcapsOutput{}, err
	}
	if in.OutputPath != "" {
		written, werr := s.applyOutputPath(ctx, in.OutputPath, resp.Data)
		if werr != nil {
			s.auditLog(req, "flowb_manage_pcaps", duration, "error", werr.Error())
			return nil, managePcapsOutput{}, werr
		}
		resp.Data = written
	}

	s.auditLog(req, "flowb_manage_pcaps", duration, "success", "")
	data := taskDataForTransport(ctx, s.maybeExport(in.Action, resp.Data))
	// R7：list/get 返回的资产结构是 storage 模型直出（PascalCase：ID/Name/
	// PacketCount），与其余工具的 snake_case 不一致。只在 MCP 输出面递归转
	// 键（REST/前端契约零接触——它们直接序列化模型）。
	if in.Action == "list" || in.Action == "get" {
		data = snakeCaseKeys(data)
	}
	return nil, managePcapsOutput{Action: in.Action, Data: data}, nil
}

// snakeCaseKeys recursively rewrites map keys from PascalCase (or camelCase)
// to snake_case. Storage models carry no json tags (REST/frontend consume the
// Go field names), so the MCP transport layer normalizes its own output here.
func snakeCaseKeys(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, val := range t {
			out[toSnakeCase(k)] = snakeCaseKeys(val)
		}
		return out
	case []interface{}:
		for i, val := range t {
			t[i] = snakeCaseKeys(val)
		}
		return t
	default:
		return v
	}
}

// toSnakeCase converts "PacketCount"→"packet_count", "ID"→"id",
// "UserID"→"user_id", "CreatedAt"→"created_at", "PcapAssetID"→"pcap_asset_id".
// Runs of uppercase (ID, TS) collapse into one word boundary.
func toSnakeCase(k string) string {
	var b strings.Builder
	runes := []rune(k)
	for i, r := range runes {
		if r >= 'A' && r <= 'Z' {
			prevLower := i > 0 && !(runes[i-1] >= 'A' && runes[i-1] <= 'Z')
			// 边界：大写前是小写（PacketCount 的 C），或大写串结束于下一个
			// 小写前（UserID 的 I——D 后是小写则 I 是新词首）。
			nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if i > 0 && (prevLower || nextLower) {
				b.WriteRune('_')
			}
			b.WriteRune(r + 32)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// handlePcapImport reads a local file via ImportFromPath (bypasses multipart).
func (s *Server) handlePcapImport(ctx context.Context, h *rest.PcapHandler, in managePcapsInput) (*backendResponse, error) {
	if in.FilePath == "" {
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: "file_path is required for import action",
		}
	}
	// Path validation (defense-in-depth): reject obvious path-traversal patterns
	// and require an absolute path. The MCP server runs on the same host as
	// the trafficgen backend, so file_path is a server-side path -- but we still
	// block "../" sequences and relative paths to prevent the LLM from
	// accidentally pointing at sensitive files via crafted relative paths.
	// This is NOT a complete sandbox (the service account can still read any
	// file the OS user can read) -- it just catches the common cases.
	if !filepath.IsAbs(in.FilePath) {
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: "file_path must be an absolute path (got: " + in.FilePath + ")",
		}
	}
	cleaned := filepath.Clean(in.FilePath)
	if cleaned != in.FilePath {
		// filepath.Clean changed the path -> it contained "..", "//", or "./".
		// Reject rather than silently using the cleaned version, so the LLM
		// gets feedback about the suspicious path it sent.
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: "file_path contains suspicious traversal/normalization (got: " + in.FilePath + ")",
		}
	}
	asset, err := h.ImportFromPath(s.serviceUserID, in.FilePath)
	if err != nil {
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInternalError,
			Message: "import failed: " + err.Error(),
		}
	}
	data, _ := json.Marshal(asset)
	return &backendResponse{Code: 0, Data: data}, nil
}

// handlePcapDownload returns the file path + size as JSON (the LLM can then
// read the file directly). We do NOT stream the binary content through MCP.
func (s *Server) handlePcapDownload(ctx context.Context, h *rest.PcapHandler, id string) (*backendResponse, error) {
	// Fetch the asset via the Get handler (reuses ownership + ready checks).
	resp, err := s.callHandler(ctx, nil, id, nil, h.Get)
	if err != nil {
		return nil, err
	}

	// resp.Data is the asset JSON. PcapAssetModel has no JSON tags, so Go
	// uses the capitalized field names. Unmarshal matches field names
	// case-insensitively, so a tagless struct works.
	var asset struct {
		StoragePath      string
		FileSize         int64
		OriginalFilename string
	}
	if err := json.Unmarshal(resp.Data, &asset); err != nil {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "parse asset: " + err.Error()}
	}

	// download_url → the unauthenticated capability link
	// (/downloads/pcaps/<id>/download). taskDataForTransport rewrites it to
	// an absolute URL over HTTP (client-fetchable as-is) and strips it for
	// stdio (same-host clients read file_path directly).
	data, _ := json.Marshal(map[string]interface{}{
		"file_path":         asset.StoragePath,
		"file_size":         asset.FileSize,
		"original_filename": asset.OriginalFilename,
		"download_url":      "/downloads/pcaps/" + id + "/download",
	})
	adapted, _ := json.Marshal(taskDataForTransport(ctx, data))
	return &backendResponse{Code: 0, Data: adapted}, nil
}

// handlePcapBinary calls a binary-returning handler (get_packet_payload) and
// base64-encodes the result. The handler writes via c.Data(200, octet-stream,
// buf); we capture the raw bytes and wrap in {payload_base64, length}.
func (s *Server) handlePcapBinary(ctx context.Context, id, pid string, q url.Values, handler func(*gin.Context)) (*backendResponse, error) {
	params := gin.Params{{Key: "id", Value: id}, {Key: "pid", Value: pid}}
	resp, err := s.callRawHandlerWithParams(ctx, params, q, handler)
	if err != nil {
		return nil, err
	}
	return wrapBinaryAsBase64(resp.Data), nil
}

// handlePcapStreamBinary calls get_stream with dir/offset/limit query params.
func (s *Server) handlePcapStreamBinary(ctx context.Context, id, flowID string, in managePcapsInput, handler func(*gin.Context)) (*backendResponse, error) {
	q := url.Values{}
	if in.Direction != "" {
		q.Set("dir", in.Direction)
	}
	if in.Offset != nil {
		q.Set("offset", strconv.FormatInt(*in.Offset, 10))
	}
	if in.Limit != nil {
		q.Set("limit", strconv.FormatInt(*in.Limit, 10))
	}
	params := gin.Params{{Key: "id", Value: id}, {Key: "fid", Value: flowID}}
	resp, err := s.callRawHandlerWithParams(ctx, params, q, handler)
	if err != nil {
		return nil, err
	}
	wrapped := wrapBinaryAsBase64(resp.Data)
	// 空流不再静默（提示词实测 P2-⑥）：UDP 流没有重组流文件（get_stream
	// 是 TCP 语义），TCP 空流也可能是真空载荷——都指到单包路径。
	if bytes.Contains(wrapped.Data, []byte(`"length":0`)) {
		var d map[string]interface{}
		if json.Unmarshal(wrapped.Data, &d) == nil {
			d["note"] = "empty stream. UDP flows have no reassembled stream (get_stream is TCP-only) — for 'complete bytes' use list_packets {id, flow_id} then get_packet_payload {id, packet_id, scope:'frame'} per packet; for TCP this direction genuinely carries no payload."
			wrapped.Data, _ = json.Marshal(d)
		}
	}
	return wrapped, nil
}

// handlePcapBodyBinary calls get_body with dir query param.
func (s *Server) handlePcapBodyBinary(ctx context.Context, id, flowID string, in managePcapsInput, handler func(*gin.Context)) (*backendResponse, error) {
	q := url.Values{}
	if in.Direction != "" {
		q.Set("dir", in.Direction)
	}
	params := gin.Params{{Key: "id", Value: id}, {Key: "fid", Value: flowID}}
	resp, err := s.callRawHandlerWithParams(ctx, params, q, handler)
	if err != nil {
		return nil, err
	}
	return wrapBinaryAsBase64(resp.Data), nil
}

// wrapBinaryAsBase64 converts raw binary bytes to a JSON envelope
// {payload_base64, length} so the MCP SDK can marshal it cleanly.
func wrapBinaryAsBase64(raw []byte) *backendResponse {
	b64 := base64.StdEncoding.EncodeToString(raw)
	data, _ := json.Marshal(map[string]interface{}{
		"payload_base64": b64,
		"length":         len(raw),
	})
	return &backendResponse{Code: 0, Data: data}
}

// sizeQueryValue renders the size param for a list query. 0 means "all rows"
// (the REST sentinel); any other value, including a negative one, is forwarded
// verbatim so REST can apply its own contract (negative → endpoint default)
// instead of silently turning it into "all".
func sizeQueryValue(size int) string {
	if size == 0 {
		return "0"
	}
	return strconv.Itoa(size)
}

// buildPcapListQuery builds the query params for the list action.
func buildPcapListQuery(in managePcapsInput) url.Values {
	q := url.Values{}
	if in.Page > 0 {
		q.Set("page", strconv.Itoa(in.Page))
	}
	// 翻页可选（用户裁定 2026-10-04）：size 省略或 0 = 全量拉取，REST 侧
	// size=0 不加 LIMIT；给 size 才是分页。
	//
	// 负值必须原样转发：REST 对负 size 的契约是"回默认页大小"，而
	// `>0 才发、否则发 0` 会把 -1 变成"全量"，与 schema 描述正好相反——
	// 调用方以为拿到一页，实际拿到全库。
	q.Set("size", sizeQueryValue(in.Size))
	if in.Status != "" {
		q.Set("status", in.Status)
	}
	return q
}

// buildPcapPageQuery builds page/size query params with a default size hint.
func buildPcapPageQuery(in managePcapsInput, defaultSize int) url.Values {
	q := url.Values{}
	if in.Page > 0 {
		q.Set("page", strconv.Itoa(in.Page))
	}
	// 翻页可选（用户裁定 2026-10-04）：size 省略或 0 = 全量拉取。
	// defaultSize 是旧签名遗留，分页默认已由 REST 层持有。
	// 负值原样转发，理由同 buildPcapListQuery。
	q.Set("size", sizeQueryValue(in.Size))
	return q
}
