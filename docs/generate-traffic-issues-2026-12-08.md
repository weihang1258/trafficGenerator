# generate_traffic 问题清单核查（2026-12-08）

对应客户端反馈的 9 条问题。每条给出：是否真实存在、代码证据、定性、处置。
代码位置以 `trafficgen/internal/` 为根。

## 总表

| # | 问题 | 真实？ | 定性 | 处置 |
|---|---|---|---|---|
| 1 | `task_name` 与 `name` 不一致 | 是（字段确实不同） | 描述未交叉提示 | 已改描述 |
| 2 | create_batch 创建即启动，再 start 报错 | 是 | 描述不完整 | 已改描述 |
| 3 | batch 载荷必须包 `classes` | 是 | 描述写得不够直给 | 建议补说明（未改） |
| 4 | list_packets 必须给 flow_id | 是 | 描述只说 "packets of one flow" | 已改描述 |
| 5 | 不写 eth 时 dst_mac 为空 | **是，且是行为问题** | 代码缺陷（默认值没生效） | 需决策，建议加默认 |
| 6 | eth 与 vlan 的组合规则未说明 | 是（未说明） | 描述缺口；另有一条实现限制 | 需决策 |
| 7 | 打 VLAN 后的分桶语义未说明 | 是（未说明） | 描述缺口 | 需决策 |
| 8 | sctp 是否自带握手不可控 | 是 | 能力缺口（描述没错：确实没有该字段） | 需决策 |
| 9 | query_layers 的 examples 与 schema 不同源 | 是（信息互补） | 描述未点明用法 | 已改描述 |

---

## 1. `task_name` vs `name`

**确认**：`flowb_generate_traffic` 的入参是 `task_name`（tools_workflow.go:19）；`flowb_manage_tasks` 是 `name`（tools_task.go 的 manageTasksInput）。两个工具都没有另一个名字的字段，所以互传必然报 unknown field。

**定性**：描述未提示。两个工具描述各自只说自己，没有任何交叉提示。

**建议**：从统一性讲，两个工具对同一概念应该同名。但改名是破坏性变更（既有调用方、用例、文档全要跟着改）。当前只做了描述层提示，描述里写明了两个工具各自的字段名，模型不会再混用。

**若要对齐命名**，推荐方向：都给 `task_manage_tasks` 增加 `task_name` 作为 `name` 的别名（两个都接受，`name` 保留兼容），或者统一成 `task_name` 并保留 `name` 一个版本周期。这属于 API 变更，未擅自实施。

## 2. create_batch 创建即启动

**确认**：REST 侧 `task_handler.go:1628` 明确返回 `batch tasks are auto-started on creation and cannot be restarted`；`task_handler.go:1572` 注释说明 batch 任务恒按已运行处理。代码里没有“先 stop 再 start”的绕法。

**定性**：描述此前只写“创建即启动、无需 start”，没写“再调 start 会报错、也不可 stop 后重启”。

**建议**：已在 `flowb_manage_tasks` 描述里补全：不要跟 start；batch 不能再启动；要重跑只能 delete 后重新 create_batch。同时说明单条 create 仍是 pending，需要 start。

## 3. batch 载荷必须包 `classes`

**确认**：`manage_tasks` 的 `batch` 入参描述开头就是 `形状 = {classes:[{...}],global:{...}}`，示例也是 `{classes:[...]}`。拒绝直接传列表是 REST 侧 CreateBatch 的解析行为。

**定性**：描述内容是对的，但“形状 = {...}”这种写法不直给，读者容易跳过。真实痛点不是缺信息，而是信息埋得太深。

**建议**（未改）：把 batch 形状单独拎成一句直白的开头：“batch 必须是对象 `{"classes":[...]}`，classes 是数组，不是把类列表直接传给 batch；每个元素是 `{id,type,config,...}`”。这比 `形状 = {...}` 更容易照着填。

## 4. list_packets 必须给 flow_id

**确认**：tools_pcap.go:96-101，`get_flow/list_packets/get_stream/get_body` 走同一守卫，缺 `flow_id` 直接返回 `flow_id is required for action list_packets`。

**定性**：描述写的是 “(packets of one flow)”，没说 flow_id 必填，也没说 id 单给会报错。

**建议**：已改。描述里写明 flow_id 必填、只给 id 会报 `flow_id is required`、flow id 从 `list_flows {id}` 取，或跳过 ID 枚举直接用 `list_packets_by_asset {id}`。

## 5. 不写 eth 层时 dst_mac 为空（**最重要的真实缺陷**）

**确认，且不是描述问题，是行为问题。**

证据链：

- `core/strategy_convert.go:351` 对 flat 配置有 MAC 默认：`dst_mac` 缺省填 `DefaultDstMAC = 02:00:00:00:00:02`。
- 层链路径走 `extractLayerMACs`（strategy_convert.go:275-292）：只有写了 `eth` 层且给了 `dst_mac` 才回填 `spec.DstMAC`，否则返回空串。
- `applySpecToChain`（core/layers/chain_planner_chain.go:310 起）对 `eth` 层没有任何缺省注入；没有 eth 层时 `spec.DstMAC` 就是空。
- 兜底只有一条：`multicastDstMAC()`（chain_planner_gen.go:245）对组播/广播目标 IP 推导 MAC；单播目标返回空串，调用方随之留空。
- `builder.go:995-1005`：MAC 解析失败或为空时**不写这 6 字节**，缓冲区里保持零，也不报错。

结果是：单播 + 不写 eth 层 → 目的 MAC 全 0，报文根本走不到目标。`OffsetLayout.dst_mac = 0` 只是这个结果的显示。

**定性**：代码缺陷。已有默认常量 (`DefaultDstMAC`) 却没有在层链路径生效，两条路径语义不一致。

**建议**（需决策）：在 `applySpecToChain` 的 `eth` 分支（或 `extractLayerMACs` 之后的 spec 组装处）补同款默认：`spec.SrcMAC` 空 → `DefaultSrcMAC`，`spec.DstMAC` 空 → `DefaultDstMAC`。组播推导 `multicastDstMAC` 优先级不变。这样 flat 与 layer-chain 两条路径行为一致，且不改变显式写了 eth 的配置。

涉及行为变更，未擅自实施。

## 6. eth 与 vlan 的组合规则未说明

**确认**：`vlan` 的 schema 是 `DependsOn: ["eth"]`（自动补）、`OptionalOn: ["eth"]`（默认不启用），见 core/layers/registry.go:53-60。`eth` 只有 `src_mac` / `dst_mac` 两个字段。

逐条回答：

- **不写 eth 直接写 vlan 是否合法**：合法。`DependsOn` 会在补全时自动插入 `eth` 层（complete.go 的补全路径）；`OptionalOn` 只表示“不写就不启用”，不是“必须手写”。
- **此时 MAC 取什么**：见问题 5 —— 当前是空/全 0，需要修。修完后会取 `DefaultSrcMAC` / `DefaultDstMAC`。
- **QinQ 是否要写两个 vlan 层**：语法上允许重复的二层链，`[eth, vlan, vlan, ip, ...]` 能过校验（V7 只要求二层层在链首连续段）。但**引擎只支持单层 802.1Q**：`builder.go:1058-1066` 只写一个 TPID+TCI；`spec.VLAN` 是单个值（chain_planner.go 的 vlan 分支只取首个 vlan 层并 break）；解析侧 `pcapparser/offset.go:25` 的 `VlanTCOInner`（QinQ）有解析,但生成侧无写入。所以第二个 vlan 层会被**静默忽略**，这是实现限制而不是描述问题。
- **同层重复是否合法**：`[vlan, vlan]` 不会报错，但同样只有第一个生效。

**定性**：描述缺口 + 一处实现限制（QinQ 生成未实现）。

**建议**（需决策其一）：
1. 只做描述：写明“vlan 自动带 eth，无需手写；MAC 用默认值（或显式写 eth 覆盖）；**目前只支持单层 802.1Q，写多个 vlan 层只有第一个生效**”。
2. 让校验显式拒绝第二个 vlan 层，避免静默忽略。
3. 真做 QinQ 生成（builder 写两层 tag + spec 存内外两层 ID），改动较大。

推荐先 1 + 2，再按需 3。

## 7. 打 VLAN 后的分桶语义

**确认**：`computeFlowKey`（pcapparser/flow.go:1269-1305）对 tcp/udp/icmp/sctp 等使用的键**不含 VLAN**（如 `flowKeyTCPUDP(srcIP,dstIP,srcPort,dstPort,proto)`），只有 `l2` 协议才把 MAC 放进键。VLAN ID 只是存储字段（`VlanIDOuter` / `VlanIDInner`，storage/models.go:277-278），从帧里解析出来做展示，不参与分桶。

**结论**：同一四元组、不同 VLAN 的报文会被**合并到同一个 flow**；VlanIDOuter/Inner 取自该 flow 的样本，不是区分依据。

**定性**：描述缺口（这是设计选择，本身不是缺陷，但客户端无法从文档得知）。

**建议**：在 `flowb_query_layers` 或 `flowb_manage_pcaps` 的 list_flows 说明里补一句：“分桶按四元组（ICMP 按 ID、ARP 按 op 等），VLAN ID 不参与分桶——同一四元组不同 VLAN 归一条流，VlanIDOuter/Inner 只反映样本值；需要按 VLAN 区分请用 `search` 的 flow_filter”。

## 8. sctp 层没有握手开关

**确认**：registry.go:2822-2833，`sctp` 的字段只有 `verification_tag / initiate_tag / chunks / heartbeats / abort / fragment_size / src_port / dst_port`，没有 `handshake`。`protocol/sctp/sctp.go:250` 无条件发 4 次握手，`sctp.go:385` 的 `Abort` 只控制关闭方式（SHUTDOWN vs ABORT），不影响开头握手。`Heartbeats` 只控制握手与数据之间是否插 HEARTBEAT。

**结论**：当前**无法**只造无握手的数据块。描述没写错，但客户端确实需要知道这一点。

**定性**：能力缺口。

**建议**（需决策）：加 `handshake bool`（默认 true，对齐 tcp），false 时跳过 INIT/INIT-ACK/COOKIE-ECHO/COOKIE-ACK 直接从 DATA 开始。改动小（sctp.go 里把握手段包在一个条件里），但属于新增能力，需要走用例。

## 9. query_layers 的 examples 与 schema 不同源

**确认**：`examples` 来自 `layer_examples.json` + 用例语料（tools_layers.go:152-177），给的是可直接复制的完整配置；`schema` 来自 `layers.DefaultRegistry()`，只有字段名/类型/范围/默认值/depends_on，没有示例值，也没有跨字段互斥规则（这些规则在 planner 校验里）。

**定性**：描述没点明两者互补和先后顺序。

**建议**：已改。描述里写明 schema 只回答“有哪些字段/类型/范围/depends_on，不含示例值和互斥规则”；两个 action 的用法顺序是先用 examples 复制可工作的形状，再用 schema 查某个字段的类型/范围或某层的 depends_on/optional_on。

---

## 已落地的改动

**描述层（`trafficgen/internal/mcp/`）**

- `tools_workflow.go` / `tools_task.go`：`task_name` 与 `name` 互为别名——两个工具都接受
  两个键，同时给且不一致直接拒绝（不再 unknown field，也不再静默二选一）。create_batch
  描述改为「创建即自动开始并返回运行状态；相同 batch 已 pending/running 时返回原任务；
  重复发起返回错误」。
- `tools_task.go`：batch 载荷形状直给——必须是对象 `{"classes":[...]}`，classes 是数组。
- `tools_pcap.go`：`list_packets` 标明 flow_id 必填及正确取法。
- `tools_layers.go`：schema 与 examples 的分工与顺序；VLAN 不参与流转分桶（按四元组分桶，
  同四元组不同 VLAN 归一条流，VlanIDOuter/Inner 只反映样本值）。

**行为（代码）**

1. **问题 5 · 层链 MAC 缺省**（`chain_planner.go` Plan）：用户链里写了 `eth` 层时，缺
   `dst_mac`/`src_mac` 补 `DefaultDstMAC`/`DefaultSrcMAC`（与 flat 配置同源）。整链没有
   eth 的协议（ARP/DHCP/SSDP/ISIS…）照旧自推导，不会被顶掉。显式 eth 值优先，组播目标
   仍由 `multicastDstMAC` 优先推导。`flowMetaFor` 不再把 spec MAC 当层 Meta 兜底值传给
   生成器（角色相反，且会抢在组播推导之前）。
2. **问题 6 · QinQ 生成**（`core/types.go` + `core/builder.go`）：`VLAN` 增 `Inner`，链上
   连续的两个 `vlan` 层 → 外层 0x88A8 S-Tag + 内层 0x8100 C-Tag。第三个 vlan 层由
   `validateChain` 显式拒绝（不再静默丢弃）。PPPoE/MPLS 偏移按 tag 数计算。
3. **问题 8 · SCTP 握手开关**（`core/types.go` + `protocol/sctp` + registry）：
   `handshake`（默认 true）；false 时跳过 INIT/INIT-ACK/COOKIE-ECHO/COOKIE-ACK 直接从
   DATA 开始，关闭流程仍按 `abort` 走。
4. **问题 2 · create_batch 幂等 + 重跑**（`api/rest/task_handler.go`、`core/engine.go`）：
   相同 `user_id + batch_config + output_config` 且 pending/running 的任务直接返回原任务；
   已结束的 batch 可对同一 id 再发 `start` 重跑（`restartBatchTask`）。
5. **问题 1 · 字段名统一**（`tools_task.go` / `tools_workflow.go`）：`name` 与
   `task_name` 双收，冲突报错，不做破坏性改名。

**验证**：`go build ./...`、`go vet ./...` 干净；`go test ./internal/... -count=1` 全绿
（重生成 `schemas/v1/generated/layers.generated.json`：sctp 增 `handshake`）。
`TestFTPMTFL6k` 属性能阈值用例，首次跑偶发 72k pkts/s < 100k，重跑通过，与本次改动无关。

**新增用例**：`mac_default_test.go`（eth 层缺 MAC 补默认 / 显式值不被顶）、
`vlan_qinq_test.go`（QinQ 线上字节 + 单 vlan 不变）、`sctp_handshake_toggle_test.go`、
`task_name_alias_test.go`、create_batch 幂等/重跑用例（`task_batch_test.go`）。

---

## 发布与部署（v1.6.0，2026-12-08）

- commit `347568a8`，tag `v1.6.0`（已 push 到 origin/main）。
- 产物：`/home/weihang/bin/releases/tg-server-v1.6.0`，sha256
  `de9b63f37e616673993e94f369cd52909b0f60297a414a565893d6f8e2d7d4da`
  （ldflags 固定 commit/date，可复现）。
- 本服务器生产服务 `trafficgen.service` 已换到该二进制（旧版备份
  `/opt/trafficgen/bin/trafficgen.bak-v1.5.0-20261208`），`/health` healthy，
  `-version` 报 v1.6.0 (commit=347568a8)。
- 部署前用独立端口 18199 + 临时库做了端到端冒烟：create_batch 建单即跑、
  同配置换名重复提交命中同一条、start 重跑再跑一轮到 completed、running
  期间 start 被 400 拒绝、stop 正常。
- 开发实例（/home/weihang/bin/tg-server，8080/8081，root，cwd `/tmp/tg-sv-p5`）
  也已升到 dev-f1d904fc（= v1.6.0 + 本条文档提交），`8080/metrics` 200、
  `8081/mcp` initialize 正常，数据目录未动。
- **配置问题复盘**：dev 配置原先写到 `/tmp/tg-sv-p5/configs/config.yaml`
  ——tmpfs 上的临时文件，仓库又 gitignore 了 `configs/*.yaml`，没有任何持久
  副本，清 `/tmp` 就丢。现已重建并按 2026-11-23 的生成命令还原（config.dev.yaml
  + port=8080 + MCP listen 0.0.0.0:8081），**改存 `/home/weihang/tg-dev-config.yaml`**，
  `dev-deploy.sh` 用 `DEV_CONFIG` 指过去。tmpfs 只放 pcap/日志/数据库。

---

## 客户端复测轮（2026-12-08 晚，v1.6.1）

客户端复测 9 条：1、2 已修；3/4/5/6/7/8/9 仍有反馈。逐条对照真机（8081 实跑）：

| # | 客户端结论 | 实测复核 | 处置 |
|---|---|---|---|
| 3 | 载荷必须包 classes | 属实，描述开头改成直给「最外层就是 classes（数组）键」 | 描述已改 |
| 4 | list_packets 必须给 flow_id | 属实，描述早已写明（"flow_id is REQUIRED"） | 加测试钉住，无需再改 |
| 5 | OffsetLayout 里 dst_mac: 0 | **描述/视图问题，非功能缺陷**：不写 eth 的单播帧实测目的 MAC = 02:00:00:00:00:02，默认值已生效；客户端看的是解析视图 | 无需改代码 |
| 6 | eth/vlan 规则、QinQ 未说明 | QinQ 之前未写；另**上一版描述有一句错的**——「只写 vlan 会自动补 eth」，真机复测报 eth must be in the outermost run | 描述已改并纠错 |
| 7 | VLAN 不参与分桶 | 属实（设计如此），list_flows 描述补明 | 描述已改 |
| 8 | sctp 无 handshake | v1.6.0 已加字段，但没写进描述；真机实测 handshake=false 能建单跑完 | 描述已补 |
| 9 | examples 与 schema 不同源 | 设计如此（schema 只给字段表），描述已说明分工 | 无需再改 |

真机证据（8081）：
- `[{eth:{}},{vlan:100},{vlan:200},{ip},{sctp:{handshake:false}}]` 建单即跑，completed，3 包。
- 不写 eth 的单播：首帧 `dst=02:00:00:00:00:02 src=02:00:00:00:00:01`。
- 只写 vlan 不给 eth：报 `eth must be in the outermost run`（说明 dep 不会自动补）。
- 显式 eth：up 帧源 = 配置里的 dst_mac（链路径角色互换，既有语义）。

新增 `TestClientFacingDescriptionsCoverKnownTraps`：逐条断言描述含这些关键字，
并禁止「vlan 自动补 eth」的错误说法回潮。

发布：v1.6.1，commit `dfeb767b`，sha256 `ec8a6b91…`；生产 trafficgen.service 与
开发实例（8080/8081）均已切换，`/health` healthy。

## 问题 5 定位结论（2026-12-08 晚，v1.6.2）

**定性：程序问题（解析/布局层），不是出包问题。**

根因：`pcapparser.ExtractOffsetLayout` 里 `L2Start = 0`，而 `DstMAC =
L2Start + 0`（`internal/pcapparser/offset.go:79-82`）。也就是说**目的 MAC
的偏移永远是 0**，既不是真实位置，也没有被重新编号成"缺失 = -1"（结构体里
其它字段都初始化成 -1，只有它落在合法的 0 上）。客户端看到的 `dst_mac: 0`
就是这个 0，`src_mac: 6`、`vlan_tco: 14`、`l3_start: 14/18` 都正常。

影响面（实测确认）：
1. 出包正确——不写 eth 的单播帧首包 `dst=02:00:00:00:00:02`，显式 eth 也按配置落线。
   所以生成侧没有缺陷。
2. 重写器踩坑：`dst_mac` 重写规则读到 0 会当有效偏移，去改写帧头前 6 字节。

处置：在重写器消费侧把 `dst_mac == 0` 视为缺失（`internal/replay/rule.go`
`genFieldPatches`），并加回归测试 `TestGenFieldPatches_DstMACZeroOffsetRejected`。
没有改发布出去的 0——那要动存储里的历史 JSON 和一堆结构相等断言，风险大于
收益；消费侧一处守卫更小。

未一并修的同类项（记录待办）：
- `l3_start` / `l4_start` 的 0 同样与"缺失"不可区分，但以太网帧至少 14 字节头，
  0 在现实中不会出现；目前只有 `l3<0` 守卫。
- 视图层如果想让客户端看到"真实偏移"，应在 pcapparser 侧把 DstMAC 记成
  `-1`（无关 eth 的协议）或别用 0 起点表达——属于更动的设计，单独排期。

发布：v1.6.2，commit `6927e33f`，sha256 `a74683ac…`；生产 trafficgen.service 与
开发实例均已切换，`/health` healthy。

## 第二轮复测（2026-12-08，v1.6.3）

客户端 6 条里 3 条已确认修复（task_name/name、create_batch 自动启动、sctp handshake），
剩下 6 条逐条分析：

| # | 客户端说 | 我的判断 | 处置 |
|---|---|---|---|
| ① classes 骨架 | 描述没给完整可复制 JSON | **描述问题**，属实：只写了“最外层是 classes”，没给骨架 | v1.6.1 已改成直给；本轮**实测骨架仍可复制**（描述里带示例） |
| ② list_packets 缺 flow_id | 报错没说怎么办 | **描述问题 + 程序提示问题**：报错只有一句 flow_id is required | v1.6.3 改报错，直接给两条出路 |
| ③ eth 的 MAC description 为空 | 属实 | **描述问题**：registry 里 1554 个字段只写了 69 条 Description | v1.6.3 用补充表覆盖 9 个关键字段 |
| ④ vlan 无内外层字段、QtQ 无写法 | 属实 | **描述问题**：vlan 只有 id/priority 是设计如此（靠层顺序表达内外层），但没说 | v1.6.1 描述已写；v1.6.3 把说明补到 schema 字段上 |
| ⑤ VLAN 不参与 FlowKey | 属实 | **设计如此**（按五元组分桶），描述未说 | v1.6.1 list_flows 描述已写 |
| ⑥ schema 字段 description 大量为空 | 属实 | 同 ③ | v1.6.3 只补最常踩的 9 个；**1485/1554 仍为空，是遗留面** |

**遗留面（明确记录，未做）**：registry 里 1485 个字段没有 Description。
逐条补要改 108 个注册块并重新生成 layers.generated.json，属独立工作量；
建议按协议分批补（先 tcp/udp/ip/dns/http 这批最常用的），不做一次性大改。

发布：v1.6.3，commit `a0e6a94a`，sha256 `4c55ef46…`；生产与 8081 开发实例均已切换。
