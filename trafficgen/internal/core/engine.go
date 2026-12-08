package core

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.uber.org/zap"
)

// Engine is the main traffic generation engine.
type Engine struct {
	config    EngineConfig
	planners  map[string]ProtocolPlanner
	buildFunc func(PacketConfig) ([]byte, error)
	// replayPlanner handles TrafficClass.Type=="replay" (§16.12). May be nil if
	// replay isn't wired (then replay classes are rejected).
	replayPlanner ReplayPlanner
	// layerPlannerFactory builds a per-task ChainPlanner from a "layers"
	// config JSON (P2c 层链驱动生成). Injected by the server via
	// SetLayerPlannerFactory (wired to layers.BuildLayersPlanner in
	// cmd/server/main.go); nil when layers aren't wired (unit tests).
	// layerPlanners holds the built planners per task ID; written during
	// SubmitTask (pre-Start or while running, guarded by taskMu) and read
	// by ConfigWorkers after Start, so all reads happen after the last
	// write for any running task (engine adds tasks before the workers
	// can observe them — SubmitTask and Start are synchronized by the
	// caller, and per-task ID writes happen-before the task's first
	// config reaches the worker via the task channel).
	layerPlannerFactory func(protocol string, layersJSON json.RawMessage) (ProtocolPlanner, error)
	layerPlanners       map[string]ProtocolPlanner

	// Channels
	taskChan chan Task
	// stopChan is a closed-during-stop guard. SubmitTask selects on it so a
	// concurrent submit racing Engine.Stop cannot send on a closed taskChan
	// (send-on-closed panic). Never closed in place; rebuilt as an open chan
	// at Start and swapped for a closed chan at Stop. channelMu guards the
	// taskChan + stopChan pointer pair so reads and writes of both fields
	// are atomic across Stop/Start cycles (avoids field-level data race
	// between SubmitTask reading them and Stop/Start swapping them).
	stopChan  chan struct{}
	channelMu sync.Mutex
	// packetChan removed: replaced by shardedPacketChan (one per OutputWorker).

	// Sharded config channel: one per PacketWorker. ConfigWorker pushes to
	// shardedConfigChan[shardIdx] after computing shardIdx from group_id or
	// 4-tuple hash. Each PacketWorker reads only its own shard, guaranteeing
	// per-flow FIFO (spec §3.1).
	shardedConfigChan []chan PacketConfig
	// Sharded packet channel: one per OutputWorker. PacketWorker pushes to
	// shardedPacketChan[w.id] (same shardIdx as its config shard). Each
	// OutputWorker reads only its own shard. This closes the second ordering
	// gap: without sharding here, multiple OutputWorkers pulling from a shared
	// packetChan would reorder same-flow packets (large packet slow, small
	// packet fast -> small overtakes large on the wire).
	shardedPacketChan  []chan PacketOutput
	shardSeed          maphash.Seed       // random seed for hash, anti-flooding
	shardCounts        []atomic.Int64     // per-shard enqueue count, for imbalance monitor
	shardPrevCounts    []int64            // 上次统计样本（差分快照，仅统计 ticker goroutine 触碰）——D-PERF-1 裁定 5
	shardMonitorCancel context.CancelFunc // stops runShardMonitor on Engine.Stop

	// Workers
	configWorkers []*ConfigWorker
	packetWorkers []*PacketWorker
	outputWorkers []*OutputWorker

	// Buffers
	buffer *PacketBuffer

	// Output writers indexed by task ID for per-task output routing
	outputWriters map[string]PacketWriter
	// dualWriters holds the two writers (c2s, s2c) for dual-port tasks (§16.11).
	// When present for a task, the OutputWorker routes by Direction instead of
	// using outputWriters[taskID].
	dualWriters map[string]*DualPortWriter
	outputMu    sync.RWMutex

	// Rate limiters
	rateLimiters map[string]*TokenBucket
	rateMu       sync.RWMutex

	// Flow counters for task-level flows ceiling. Keyed by parentTaskID.
	flowCounters map[string]*int64

	// Packet counters for task-level packets ceiling (D-REQ-1 批 1: total
	// packets across all strategies of the parent task). Keyed by
	// parentTaskID (or task ID when standalone).
	packetCounters map[string]*int64

	// taskGates：任务级 bps 的生成端有界在途窗口（R9 设计对齐）。容量 =
	// max(2, rateBytes/512) 包——deadline 时在途仅窗口量级，限速排空亚秒
	// 级，配额路径零丢弃。Keyed by task.fcKey()。
	taskGates map[string]chan struct{}

	// State
	running   atomic.Bool
	wg        sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc
	taskStore map[string]*taskEntry
	taskMu    sync.RWMutex

	// CPU monitoring baseline (recorded at Start)
	startWallClock time.Time
	startCPUTime   time.Duration

	// maxTasks caps the number of concurrently active tasks (0 = unlimited).
	// Set from persisted settings; enforced in SubmitTask.
	maxTasks atomic.Int64

	// Callbacks
	OnTaskComplete   func(taskID string)                                    // called when a task finishes (completed or failed)
	OnTaskFailed     func(taskID string, errMsg string)                     // called when a task fails with error message
	OnBufferOverflow func(taskID string, dropped int)                       // called when buffer overflows
	OnOutputError    func(taskID string, err error)                         // called when output writer fails
	OnProgress       func(taskID string, progress float64, stats TaskStats) // called when task progress changes

	// Error handling
	fatalError atomic.Value

	// payloadCache holds the engine-wide PayloadCache used to resolve
	// FileSource payloads for ftp/sip/sctp/http/icmp planners. The server
	// (cmd/server) constructs it from a filesystem.Filesystem and calls
	// SetPayloadCache once at startup; the worker reads it via
	// PayloadCache() and injects it into each task's ctx via
	// WithPayloadCache so planners can call PayloadCacheFrom(ctx).
	// May be nil when the engine runs without a filesystem (e.g. tests,
	// or a deployment that doesn't use FileSource); planners treat nil
	// as "skip FileSource resolution" rather than erroring.
	payloadCache *PayloadCache
}

// PacketWriter writes raw packets to an output (pcap file, network interface, etc.).
type PacketWriter interface {
	WritePackets(packets [][]byte) error
	Close() error
}

// TimedWriter is an optional interface a PacketWriter may implement to receive
// the scheduled send timestamp for each packet (§12: pcap output uses the
// scheduled send time, not time.Now()). The OutputWorker prefers
// WriteTimedPackets when the writer implements this interface; otherwise it
// falls back to WritePackets (which stamps time.Now() internally).
type TimedWriter interface {
	WriteTimedPackets(packets []PacketOutput) error
}

// writePacketsTo dispatches a single PacketOutput to a writer, preferring the
// timed path when available so pcap output preserves the scheduled send time.
func writePacketsTo(w PacketWriter, out PacketOutput) error {
	if tw, ok := w.(TimedWriter); ok {
		return tw.WriteTimedPackets([]PacketOutput{out})
	}
	return w.WritePackets([][]byte{out.Data})
}

// PacketOutput carries a built packet with its routing metadata.
type PacketOutput struct {
	Data        []byte
	Metadata    map[string]interface{}
	FlowID      string
	PacketIndex uint64
	Direction   string    // c2s|s2c (or up|down for synth) -- drives dual-port routing
	Timestamp   time.Time // scheduled send time (§12: pcap output uses this, not time.Now())
}

type taskEntry struct {
	task   *Task
	status *TaskStatus
	cancel context.CancelFunc
	// ctx 任务级派生上下文（含 time deadline）——D-PERF-2：限速等待感知
	// 任务终态（引擎级 ctx 感知不到任务 deadline，复测 #3 P1 根因）。
	ctx context.Context
	// flowsSeen：FlowsCount 计数源（第14轮 B2：TaskStats.FlowsCount/BytesSent
	// 曾"无计数源恒零"）。FlowID 在 OnPacketWritten 处可见，集合内存上界=
	// 流数，任务完成即随 entry 释放。
	flowsSeen map[string]struct{}

	// timeBudget：时间模式（任务级 time / 策略级 Duration / 批量 Duration）
	// 的截止时长——R8 附带观察：时间模式 drain 前 totalConfigs 未知，进度
	// 恒 0 直到跳 100。有预算时进度按 elapsed/budget 映射，进度条可用。
	timeBudget time.Duration

	// Pipeline drain tracking: ConfigWorker sets totalConfigs when done,
	// OutputWorker increments writtenPackets per write, PacketWorker reports
	// build failures via OnPacketBuildError.
	// Completion fires when totalConfigs > 0 and every planned config is
	// accounted for (writtenPackets + errorPackets >= totalConfigs).
	totalConfigs   int64
	writtenPackets int64
	errorPackets   int64
	firstBuildErr  string
}

// EngineConfig for engine configuration.
type EngineConfig struct {
	ConfigWorkers  int
	PacketWorkers  int
	OutputWorkers  int
	BufferSize     int
	QueueSize      int
	MaxBufferBytes int64
	// ReplayOrderPreserve caps PacketWorkers to 1 when true, preserving pcap
	// file order for replay tasks (§13 hard guarantee). Multi-worker replay is
	// v2 (§17: "多 PacketWorker 并行 replay 保序需单工，暂缓"). Set this when
	// the engine will run replay tasks; synth-only engines can use N workers.
	ReplayOrderPreserve bool
	// MinMTU is the minimum NIC MTU enforced at task start. If an interface's
	// MTU is below this value, trafficgen runs `ip link set dev <iface> mtu
	// <min_mtu>` (requires CAP_NET_ADMIN / root) before submitting the task.
	// Original MTU is NOT restored after the task ends (logged at WARN).
	// 0 disables the check. Default 2000 (set by config defaults).
	MinMTU int
}

// NewEngine creates a new traffic engine.
func NewEngine(config EngineConfig) *Engine {
	return &Engine{
		config:         config,
		planners:       make(map[string]ProtocolPlanner),
		rateLimiters:   make(map[string]*TokenBucket),
		flowCounters:   make(map[string]*int64),
		packetCounters: make(map[string]*int64),
		taskGates:      make(map[string]chan struct{}),
		taskStore:      make(map[string]*taskEntry),
		outputWriters:  make(map[string]PacketWriter),
		dualWriters:    make(map[string]*DualPortWriter),
		layerPlanners:  make(map[string]ProtocolPlanner),
	}
}

// RegisterPlanner registers a protocol planner.
func (e *Engine) RegisterPlanner(planner ProtocolPlanner) {
	e.planners[planner.Name()] = planner
}

// SetLayerPlannerFactory wires the injected layer-planner factory (P2c 层链
// 驱动生成). It builds a per-task ChainPlanner from a raw "layers" config
// JSON. The server wires it to layers.BuildLayersPlanner in main.go; core
// itself cannot import layers (layers imports core). Must be called before
// Start — the factory is read by SubmitTask but never mutated afterwards.
func (e *Engine) SetLayerPlannerFactory(fn func(protocol string, layersJSON json.RawMessage) (ProtocolPlanner, error)) {
	e.layerPlannerFactory = fn
}

// layerPlannerFor returns the per-task ChainPlanner for taskID, or nil when
// the task has no layers config (legacy protocol-name path). RLock guards the
// map read against concurrent deletes at task completion (FailTask /
// SetTaskTotalConfigs / StopTask all hold taskMu when removing entries).
func (e *Engine) layerPlannerFor(taskID string) ProtocolPlanner {
	e.taskMu.RLock()
	defer e.taskMu.RUnlock()
	return e.layerPlanners[taskID]
}

// ListProtocols returns all registered protocol names.
func (e *Engine) ListProtocols() []string {
	names := make([]string, 0, len(e.planners))
	for name := range e.planners {
		names = append(names, name)
	}
	return names
}

// SetBuildFunc sets the packet building function.
func (e *Engine) SetBuildFunc(fn func(PacketConfig) ([]byte, error)) {
	e.buildFunc = fn
}

// SetPayloadCache wires the engine-wide PayloadCache used to resolve
// FileSource payloads. The cache is constructed by the server (cmd/server)
// from a filesystem.Filesystem and set once at startup. The worker reads
// it via PayloadCache() and injects it into each task's ctx so the
// ftp/sip/sctp/http/icmp planners can call PayloadCacheFrom(ctx). May be
// left nil when FileSource isn't used.
func (e *Engine) SetPayloadCache(pc *PayloadCache) {
	e.payloadCache = pc
}

// PayloadCache returns the cache set by SetPayloadCache, or nil if none
// was set. The worker uses this to inject the cache into per-task ctx
// via WithPayloadCache.
func (e *Engine) PayloadCache() *PayloadCache {
	return e.payloadCache
}

// MinMTU returns the configured minimum NIC MTU enforced at task start.
// Returns 0 when the check is disabled. Callers (task handler) use this
// to decide whether to run `ip link set` before submitting a task.
func (e *Engine) MinMTU() int {
	return e.config.MinMTU
}

// DualPortWriter holds the two writers for a dual-port task: C2S (client->server,
// primary interface) and S2C (server->client, secondary interface).
type DualPortWriter struct {
	C2S PacketWriter
	S2C PacketWriter
}

// RegisterDualWriter registers a dual-port writer pair for a task (§16.11).
// When set, the OutputWorker routes packets by Direction to the matching writer.
func (e *Engine) RegisterDualWriter(taskID string, c2s, s2c PacketWriter) {
	e.outputMu.Lock()
	e.dualWriters[taskID] = &DualPortWriter{C2S: c2s, S2C: s2c}
	e.outputMu.Unlock()
}

// UnregisterDualWriter removes + closes a task's dual-port writers.
func (e *Engine) UnregisterDualWriter(taskID string) {
	e.outputMu.Lock()
	dw, ok := e.dualWriters[taskID]
	if ok {
		delete(e.dualWriters, taskID)
	}
	e.outputMu.Unlock()
	if ok && dw != nil {
		if dw.C2S != nil {
			dw.C2S.Close()
		}
		if dw.S2C != nil {
			dw.S2C.Close()
		}
	}
}

// GetDualWriter returns the dual-port writer pair for a task (or nil).
func (e *Engine) GetDualWriter(taskID string) *DualPortWriter {
	e.outputMu.RLock()
	defer e.outputMu.RUnlock()
	return e.dualWriters[taskID]
}

// DualWriterIDs returns the task IDs that currently have a registered dual-port
// writer. Used to verify that failed task creation cleans up after itself.
func (e *Engine) DualWriterIDs() []string {
	e.outputMu.RLock()
	defer e.outputMu.RUnlock()
	ids := make([]string, 0, len(e.dualWriters))
	for id := range e.dualWriters {
		ids = append(ids, id)
	}
	return ids
}

// OutputWriterIDs returns the task IDs that currently have a registered
// single-port writer. Symmetric with DualWriterIDs: lets a test verify that a
// failed start unregisters the writers it opened.
func (e *Engine) OutputWriterIDs() []string {
	e.outputMu.RLock()
	defer e.outputMu.RUnlock()
	ids := make([]string, 0, len(e.outputWriters))
	for id := range e.outputWriters {
		ids = append(ids, id)
	}
	return ids
}

// SetReplayPlanner registers the replay planner (handles TrafficClass.Type=="replay").
func (e *Engine) SetReplayPlanner(p ReplayPlanner) {
	e.replayPlanner = p
}

// RegisterOutputWriter registers a packet writer for a task.
func (e *Engine) RegisterOutputWriter(taskID string, writer PacketWriter) {
	e.outputMu.Lock()
	e.outputWriters[taskID] = writer
	e.outputMu.Unlock()
}

// UnregisterOutputWriter removes and closes a task's output writer. Close runs
// outside the outputMu lock because PCAPWriter.Close fsyncs (can block); holding
// the write-lock during fsync would stall all packet output across all tasks.
func (e *Engine) UnregisterOutputWriter(taskID string) {
	e.outputMu.Lock()
	w, ok := e.outputWriters[taskID]
	if ok {
		delete(e.outputWriters, taskID)
	}
	e.outputMu.Unlock()
	if ok && w != nil {
		w.Close()
	}
}

// Start starts the engine.
func (e *Engine) Start() error {
	if e.running.Load() {
		return fmt.Errorf("engine already running")
	}

	// Initialize context
	e.ctx, e.cancel = context.WithCancel(context.Background())

	// Initialize channels
	e.channelMu.Lock()
	e.taskChan = make(chan Task, e.config.QueueSize)
	e.stopChan = make(chan struct{})
	e.channelMu.Unlock()
	e.shardSeed = maphash.MakeSeed()
	pw := e.config.PacketWorkers
	if pw <= 0 {
		pw = 1
	}
	// ReplayOrderPreserve no longer caps PacketWorkers to 1 (spec §8.3):
	// replay with empty group_id uses implicit gID "taskID:classID" so all
	// packets land on one shard via hash, preserving pcap order without
	// forcing single-worker.
	e.shardedConfigChan = make([]chan PacketConfig, pw)
	e.shardCounts = make([]atomic.Int64, pw)
	for i := 0; i < pw; i++ {
		e.shardedConfigChan[i] = make(chan PacketConfig, e.config.QueueSize*2)
	}
	// Sharded packet channel: OutputWorkers count forced to PacketWorkers
	// count so each OutputWorker[i] reads shardedPacketChan[i] (1:1 with
	// PacketWorker[i]). This closes the OutputWorker-layer ordering gap.
	ow := e.config.OutputWorkers
	if ow != pw {
		zap.L().Info("forcing OutputWorkers=PacketWorkers for shard 1:1 mapping",
			zap.Int("configured_output_workers", ow),
			zap.Int("actual_output_workers", pw))
		ow = pw
	}
	e.shardedPacketChan = make([]chan PacketOutput, ow)
	for i := 0; i < ow; i++ {
		e.shardedPacketChan[i] = make(chan PacketOutput, e.config.QueueSize*2)
	}

	// Initialize buffer
	e.buffer = NewPacketBuffer(PacketBufferConfig{
		Size:           e.config.BufferSize,
		MaxBytes:       e.config.MaxBufferBytes,
		EnableCombined: true,
	})

	// Start config workers
	e.configWorkers = make([]*ConfigWorker, e.config.ConfigWorkers)
	for i := 0; i < e.config.ConfigWorkers; i++ {
		e.wg.Add(1)
		// ConfigWorker accesses sharded channels via w.engine.shardedConfigChan
		worker := NewConfigWorker(i, e.planners, e.replayPlanner, e.taskChan, &e.wg, e)
		worker.SetOnTaskDone(func(taskID string, err error, count int64) {
			if err != nil {
				e.FailTask(taskID, err.Error())
			} else {
				e.SetTaskTotalConfigs(taskID, count)
			}
		})

		e.configWorkers[i] = worker
		worker.Start()
	}

	// Default buildFunc if none registered
	buildFn := e.buildFunc
	if buildFn == nil {
		buildFn = func(config PacketConfig) ([]byte, error) {
			return make([]byte, 64), nil
		}
	}

	// Start packet workers, one per shard.
	e.packetWorkers = make([]*PacketWorker, pw)
	for i := 0; i < pw; i++ {
		e.wg.Add(1)
		// Each PacketWorker reads only its own config shard channel and
		// writes to its own packet shard channel (same index i).
		worker := NewPacketWorker(i, e.shardedConfigChan[i], buildFn, &e.wg, e)
		e.packetWorkers[i] = worker
		worker.Start()
	}

	// Start output workers, one per shard (ow == pw enforced above).
	e.outputWorkers = make([]*OutputWorker, ow)
	for i := 0; i < ow; i++ {
		e.wg.Add(1)
		worker := NewOutputWorker(i, e.shardedPacketChan[i], e.buffer, e, &e.wg)
		e.outputWorkers[i] = worker
		worker.Start()
	}

	e.running.Store(true)

	// Start shard load imbalance monitor (spec §7.2)
	monCtx, monCancel := context.WithCancel(context.Background())
	e.shardMonitorCancel = monCancel
	go e.runShardMonitor(monCtx)

	// Record CPU monitoring baseline.
	e.startWallClock = time.Now()
	if usage, err := getProcessCPUTime(); err == nil {
		e.startCPUTime = usage
	}

	// D-PERF-1（复测回执 J1 小注）：output_workers 打生效值（shard 1:1
	// 映射强制 = packet_workers），配置值在上方 forcing 日志——两处口径
	// 不再一个打配置一个打生效。
	zap.L().Info("engine started",
		zap.Int("config_workers", e.config.ConfigWorkers),
		zap.Int("packet_workers", e.config.PacketWorkers),
		zap.Int("output_workers", len(e.outputWorkers)),
	)

	return nil
}

// Stop stops the engine.
func (e *Engine) Stop() {
	if !e.running.Load() {
		return
	}

	e.running.Store(false)

	// Stop shard load monitor first (no more warnings during shutdown)
	if e.shardMonitorCancel != nil {
		e.shardMonitorCancel()
		e.shardMonitorCancel = nil
	}

	// Swap taskChan for a stop guard so a concurrent SubmitTask racing this
	// Stop selects the stopChan branch instead of sending on a closed
	// taskChan (send-on-closed panic). The channel is never closed.
	stopChan := make(chan struct{})
	close(stopChan)
	e.channelMu.Lock()
	e.stopChan = stopChan
	e.channelMu.Unlock()

	// Cancel engine context (also cancels per-task contexts derived from it)
	e.cancel()

	// Cancel all worker contexts so they exit their select loops
	for _, w := range e.configWorkers {
		w.Stop()
	}
	for _, w := range e.packetWorkers {
		w.Stop()
	}
	for _, w := range e.outputWorkers {
		w.Stop()
	}

	// Wait for all workers to finish
	e.wg.Wait()

	// Close remaining channels (safe now since all workers exited)
	for i := range e.shardedConfigChan {
		close(e.shardedConfigChan[i])
	}
	e.shardedConfigChan = nil
	for i := range e.shardedPacketChan {
		close(e.shardedPacketChan[i])
	}
	e.shardedPacketChan = nil

	// Close buffer
	if e.buffer != nil {
		e.buffer.Close()
	}

	// Close all registered output writers. Without this, stopping the engine
	// mid-task leaks file handles and skips the PCAPWriter Close fsync (data
	// loss). Close outside the outputMu lock to avoid blocking output.
	e.outputMu.Lock()
	writers := make([]PacketWriter, 0, len(e.outputWriters))
	for id, w := range e.outputWriters {
		writers = append(writers, w)
		delete(e.outputWriters, id)
	}
	e.outputMu.Unlock()
	for _, w := range writers {
		if w != nil {
			w.Close()
		}
	}

	// Close dual-port writer pairs (same leak-prevention rationale).
	e.outputMu.Lock()
	duals := make([]*DualPortWriter, 0, len(e.dualWriters))
	for id, dw := range e.dualWriters {
		duals = append(duals, dw)
		delete(e.dualWriters, id)
	}
	e.outputMu.Unlock()
	for _, dw := range duals {
		if dw != nil {
			if dw.C2S != nil {
				dw.C2S.Close()
			}
			if dw.S2C != nil {
				dw.S2C.Close()
			}
		}
	}

	zap.L().Info("engine stopped")
}

// runShardMonitor periodically samples shardCounts and warns on severe
// imbalance (spec §7.2). Does NOT do dynamic rebalance — that would break
// per-flow ordering (shardIdx is sticky for a given gID).
func (e *Engine) runShardMonitor(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.checkShardBalance()
		}
	}
}

// ConcurrencyStats returns the task-level concurrency surface (D-PERF-1
// 裁定 4，复测回执 N1 前的 BUG-12 关单三条件之一)：worker 数、队列深度、
// 输出 worker 数——"我的任务为什么排队"的可见性三元组。pending 任务数由
// 调用方（DB 面）附带。
func (e *Engine) ConcurrencyStats() map[string]interface{} {
	stats := map[string]interface{}{
		"config_workers": len(e.configWorkers),
		"packet_workers": len(e.packetWorkers),
		"queue_depth":    len(e.taskChan),
	}
	if e.outputWorkers != nil {
		stats["output_workers"] = len(e.outputWorkers)
	}
	return stats
}

// shardPrevCounts holds the previous cumulative sample for the differential
// shard-balance report (D-PERF-1 裁定 5)：checkShardBalance 由统计 ticker
// 单 goroutine 每 10s 调用，普通切片即可。首调差分=全量（与旧累计口径
// 首次观测一致，4 个既有置数后首调测试兼容）。
var _ = struct{}{}

// checkShardBalance warns if any shard's near-window packet count exceeds 3x
// the window average. D-PERF-1（BUG-13）：旧口径用开机累计值对累计均值——
// 早期偏斜永久保留在数字里（客户端实测"shard 0 为均值 8 倍"假象）。改为
// 差分快照：本窗增量 = 当前累计 − 上次样本；首调差分=全量（口径平滑过渡）。
func (e *Engine) checkShardBalance() {
	n := len(e.shardCounts)
	if n == 0 {
		return
	}
	if len(e.shardPrevCounts) != n {
		e.shardPrevCounts = make([]int64, n)
	}
	var sum int64
	counts := make([]int64, n)
	for i := range e.shardCounts {
		delta := e.shardCounts[i].Load() - e.shardPrevCounts[i]
		if delta < 0 {
			delta = 0 // 计数器不会回退，防御性钳制
		}
		counts[i] = delta
		sum += delta
	}
	for i := range e.shardCounts {
		e.shardPrevCounts[i] = e.shardCounts[i].Load()
	}
	avg := sum / int64(n)
	if avg == 0 {
		return
	}
	for i, c := range counts {
		if c > avg*3 {
			zap.L().Warn("shard load imbalance detected (near-window deltas)",
				zap.Int("shard_idx", i),
				zap.Int64("packets", c),
				zap.Int64("avg", avg),
				zap.String("hint", "same 4-tuple/group_id keys stick to one shard by design (in-flow FIFO); rolling-window deltas only"),
			)
		}
	}
}

// SubmitTask submits a task for execution.
func (e *Engine) SubmitTask(task Task) error {
	if !e.running.Load() {
		return fmt.Errorf("engine not running")
	}

	// Validate task
	if err := ValidateTask(task); err != nil {
		return fmt.Errorf("task validation failed: %w", err)
	}

	// Enforce max concurrent tasks (0 = unlimited).
	if max := e.maxTasks.Load(); max > 0 && int64(e.activeTaskCount()) >= max {
		return fmt.Errorf("max_tasks limit reached (%d active)", max)
	}

	// Wire rate limit: per-strategy child bucket + optional task-level parent
	// bucket (ceiling). Child bucket is keyed by ClassID (= engine task ID);
	// parent bucket is keyed by ParentTaskID.
	if task.Batch != nil {
		// Mixed traffic: create an independent bucket per class, keyed
		// "taskID:classID" so classes sharing the engine don't collide.
		for _, c := range task.Batch.Classes {
			if c.BPS == "" {
				continue
			}
			bps, err := ParseBPS(c.BPS)
			if err != nil {
				return fmt.Errorf("class %s invalid bps %q: %w", c.ID, c.BPS, err)
			}
			if bps > 0 {
				e.SetClassRateLimit(task.ID+":"+c.ID, bps)
			}
		}
	} else if task.Spec.BPS != "" {
		// Single-protocol / strategy-reference: child bucket keyed by ClassID.
		bps, err := ParseBPS(task.Spec.BPS)
		if err != nil {
			return fmt.Errorf("invalid bps %q: %w", task.Spec.BPS, err)
		}
		if bps > 0 {
			e.SetClassRateLimit(task.ClassID, bps)
		}
	}
	// Task-level BPS ceiling: parent bucket keyed by ParentTaskID.
	// TaskFCValue is already in bps (stored raw in TaskModel.FlowControl), so
	// convert directly -- a formatBPS->ParseBPS string round-trip would lose
	// precision (e.g. 1.5Gbps rounds to "2G").
	// 第14轮 B2：task 级 bps 桶两种模式各归其键——batch 走 parent 键
	// （worker parent-bucket 路径，既有测试锁定）；单发此前完全不消费
	// （flow_control bps 对 standalone generate_traffic 瞬完），桶键=task.ID，
	// worker 按 metadata task_id 查用。
	if task.TaskFCType == "bps" {
		if bps := int64(task.TaskFCValue); bps > 0 {
			if task.ParentTaskID != "" {
				e.SetClassRateLimit(task.ParentTaskID, bps)
			} else {
				e.SetClassRateLimit(task.ID, bps)
			}
			// R9 设计对齐：生成端有界在途窗口。速率配额下 ConfigWorker 每
			// 转发一个配置占一槽，写出后归还——队列常态近空，deadline 时
			// 在途仅窗口量级（限速排空亚秒级），配额路径零丢弃。
			rateBytes := bps / 8
			w := rateBytes / 512
			if w < 2 {
				w = 2
			}
			e.rateMu.Lock()
			e.taskGates[task.fcKey()] = make(chan struct{}, w)
			e.rateMu.Unlock()
		}
	}
	// Task-level flows ceiling: lazily create a shared counter.
	if task.TaskFCType == "flows" && task.ParentTaskID != "" {
		e.getOrCreateFlowCounter(task.ParentTaskID)
	}
	// Task-level packets ceiling (D-REQ-1 批 1): same lazy-create pattern.
	if task.TaskFCType == "packets" {
		e.getOrCreatePacketCounter(task.fcKey())
	}

	// P2c 层链驱动生成: a task carrying a "layers" config gets a per-task
	// ChainPlanner from the injected factory (wired to layers.BuildLayersPlanner
	// in cmd/server/main.go). The planner is stored under the task ID; the
	// worker looks it up when dispatching. Errors surface at submit time —
	// a layers config that cannot be parsed/validated fails the task
	// submission, never silently generating an empty flow.
	if task.Layers != nil {
		if e.layerPlannerFactory == nil {
			return fmt.Errorf("layers: layer planner factory not wired")
		}
		planner, err := e.layerPlannerFactory(task.Protocol, task.Layers)
		if err != nil {
			return fmt.Errorf("layers: %w", err)
		}
		e.taskMu.Lock()
		e.layerPlanners[task.ID] = planner
		e.taskMu.Unlock()
	}

	// Create per-task context for cancellation. Priority:
	//  1. batch DurationSeconds
	//  2. task-level time ceiling (min with strategy Duration)
	//  3. strategy-level Duration
	//  4. no timeout (WithCancel)
	var taskCtx context.Context
	var cancel context.CancelFunc
	var timeBudget time.Duration
	switch {
	case task.Batch != nil && task.Batch.Global.DurationSeconds > 0:
		timeBudget = time.Duration(task.Batch.Global.DurationSeconds) * time.Second
		taskCtx, cancel = context.WithTimeout(e.ctx, timeBudget)
	case task.TaskFCType == "time":
		eff := task.TaskFCValue
		if task.Spec.Duration > 0 && time.Duration(task.Spec.Duration)*time.Second < time.Duration(eff*float64(time.Second)) {
			eff = float64(task.Spec.Duration) // min(strategy, task-level)
		}
		timeBudget = time.Duration(eff * float64(time.Second))
		taskCtx, cancel = context.WithTimeout(e.ctx, timeBudget)
	case task.Spec.Duration > 0:
		timeBudget = time.Duration(task.Spec.Duration) * time.Second
		taskCtx, cancel = context.WithTimeout(e.ctx, timeBudget)
	default:
		taskCtx, cancel = context.WithCancel(e.ctx)
	}

	// D-REQ-1 批 2（time 配速率）：time 截止默认全速——语义保持（§4.17
	// 候选 c 强制 bps 被否，破坏满速压测），但建单期告警一次保证可发现性
	// （候选 b）。限速表达=跨层组合：策略 bps + 任务 time（D-ROBUST-2 实测）。
	// batch 入口不可达：batch 引擎任务 TaskFCType 恒空且 Spec 零值。
	// 两个已限速形态不属"无速率"：TaskFCType=bps（父桶限速，策略 time +
	// 任务 bps 的合法组合）；replay 任务（original/multiplier 速度按 pcap
	// 时间戳限速，Spec.BPS 仅 speed.mode=bps 时写入）。
	if task.Mode != "replay" && task.TaskFCType != "bps" &&
		(task.TaskFCType == "time" || task.Spec.Duration > 0) && task.Spec.BPS == "" {
		zap.L().Warn("time flow control without a rate limit: traffic runs at full speed until the deadline; to pace it, set bps on the strategy (strategy bps + task time compose, first reached wins)",
			zap.String("task_id", task.ID))
	}

	// Initialize task status
	status := &TaskStatus{
		TaskID:    task.ID,
		Status:    "created",
		Progress:  0,
		CreatedAt: time.Now(),
	}
	task.Ctx = taskCtx
	status.Status = "running"
	status.StartedAt = time.Now()
	// Lock across the store insert and the channel snapshot so a submit that
	// fails at the channel guard below (engine stopped between the running
	// check and the snapshot) cleans up everything this task registered —
	// including the layerPlanners entry inserted above.
	e.taskMu.Lock()
	e.taskStore[task.ID] = &taskEntry{task: &task, status: status, cancel: cancel, ctx: taskCtx, timeBudget: timeBudget}
	e.taskMu.Unlock()

	// Snapshot the channel pair under channelMu so the select below races
	// neither Stop's swap (which would make the taskChan send land on a
	// closed channel) nor Start's rebuild. The stopChan guard fires when the
	// engine stopped between the running check above and this select.
	e.channelMu.Lock()
	taskChan := e.taskChan
	stopChan := e.stopChan
	e.channelMu.Unlock()
	if taskChan == nil || stopChan == nil {
		e.taskMu.Lock()
		delete(e.taskStore, task.ID)
		delete(e.layerPlanners, task.ID)
		e.taskMu.Unlock()
		e.cleanupTaskRateLimiters(task.ID)
		return fmt.Errorf("engine not running")
	}

	// Submit task.
	select {
	case <-stopChan:
		status.Status = "failed"
		status.Error = "engine stopped during submit"
		cancel()
		e.taskMu.Lock()
		delete(e.taskStore, task.ID)
		delete(e.layerPlanners, task.ID)
		e.taskMu.Unlock()
		e.cleanupTaskRateLimiters(task.ID)
		return fmt.Errorf("engine not running")
	case taskChan <- task:
		zap.L().Info("task submitted",
			zap.String("task_id", task.ID),
			zap.String("protocol", task.Protocol),
		)
		return nil
	case <-time.After(5 * time.Second):
		status.Status = "failed"
		status.Error = "task queue full"
		cancel()
		// Clean up this task's rate limiter + taskStore entry so a queue-full
		// failure doesn't leak them (they were created above before queueing).
		e.taskMu.Lock()
		delete(e.taskStore, task.ID)
		delete(e.layerPlanners, task.ID)
		e.taskMu.Unlock()
		e.cleanupTaskRateLimiters(task.ID)
		return fmt.Errorf("task queue full")
	}
}

// StopTask stops a running task.
// CancelTask stops a task if the engine still owns it and reports whether it
// did. Unlike StopTask it is idempotent (a task that already finished or was
// never submitted is not an error) — the restart path needs "cancel whatever
// is running, then resubmit" without tripping over the completed-task case.
func (e *Engine) CancelTask(taskID string) bool {
	if _, err := e.GetTaskStatus(taskID); err != nil {
		return false
	}
	// StopTask 会删 taskStore 条目（释放 active 槽位）；并发下条目可能刚好
	// 被完成回调删掉，此时视为"已不在运行"，返回 false 即可。
	return e.StopTask(taskID) == nil
}

func (e *Engine) StopTask(taskID string) error {
	e.taskMu.Lock()
	defer e.taskMu.Unlock()

	entry, ok := e.taskStore[taskID]
	if !ok {
		return fmt.Errorf("task not found: %s", taskID)
	}

	entry.cancel()
	entry.status.Status = "stopped"
	entry.status.CompletedAt = time.Now()
	// 复测回执 #3 发现①：停止路径此前不删 taskStore 条目——完成/失败路径
	// 均有 delete（OnTaskDone :858 / FailTask :997），唯停止泄漏，累计到
	// max_tasks 后全部新提交被幻影 "max_tasks limit reached" 拒绝且不自愈
	//（stop_all 无效，仅重启恢复；124 并发现场泄漏 20 分钟）。activeTaskCount
	// = len(taskStore)（:1195）即判限面（:649），删除即释放槽位。
	delete(e.taskStore, taskID)
	delete(e.layerPlanners, taskID)

	zap.L().Info("task stopped", zap.String("task_id", taskID))
	return nil
}

// SetTaskTotalConfigs records the total number of configs for a task.
// Called by ConfigWorker after all configs are forwarded.
// Also checks for completion in case all packets were already written.
func (e *Engine) SetTaskTotalConfigs(taskID string, count int64) {
	e.taskMu.Lock()
	entry, ok := e.taskStore[taskID]
	if !ok {
		e.taskMu.Unlock()
		return
	}
	entry.totalConfigs = count
	// Complete when planning is done (onTaskDone fired) and every planned
	// config is accounted for (written, or failed to build). count == 0 is
	// legal only for time-capped tasks whose deadline fired before the first
	// config (planners that produce 0 configs without a deadline are failed
	// by the worker's 0-config guard before reaching here).
	if count == 0 || entry.writtenPackets+entry.errorPackets >= count {
		if entry.errorPackets > 0 {
			e.taskMu.Unlock()
			e.FailTask(taskID, fmt.Sprintf("packet build failed: %s", entry.firstBuildErr))
			return
		}
		entry.status.Status = "completed"
		entry.status.Progress = 100
		entry.status.CompletedAt = time.Now()
		entry.cancel()
		// R7 缺陷 B：drain 完成路径与 OnPacketWritten 完成路径对称——补发
		// 终态 OnProgress(100, 实发统计)。否则快任务（ConfigWorker 收尾时
		// 包已全部写完）从没触发过中间 progress，handler 落库 packets_sent=0
		// 而 pcap 实有数万包（复测回执 R7-CONF-B 实证）。
		finalStats := *entry.status
		delete(e.taskStore, taskID)
		delete(e.layerPlanners, taskID)
		e.taskMu.Unlock()
		e.cleanupTaskRateLimiters(taskID)
		if e.OnProgress != nil {
			e.OnProgress(taskID, 100, finalStats.Stats)
		}
		zap.L().Info("task completed (totalConfigs set after drain)", zap.String("task_id", taskID), zap.Int64("configs", count))
		if e.OnTaskComplete != nil {
			e.OnTaskComplete(taskID)
		}
		return
	}
	e.taskMu.Unlock()
}

// cleanupTaskRateLimiters removes rate limiters owned by a task: the key
// matching taskID exactly (single-protocol tasks) and any "taskID:classID"
// keys (mixed-traffic classes). Called on task completion/failure to prevent
// the rateLimiters map from growing unbounded over a long engine lifetime.
func (e *Engine) cleanupTaskRateLimiters(taskID string) {
	e.rateMu.Lock()
	defer e.rateMu.Unlock()
	delete(e.rateLimiters, taskID)
	prefix := taskID + ":"
	for k := range e.rateLimiters {
		if strings.HasPrefix(k, prefix) {
			delete(e.rateLimiters, k)
		}
	}
}

// OnPacketWritten is called by OutputWorker after writing a packet.
// When writtenPackets >= totalConfigs, the task is marked as completed.
// 第14轮 B2：带字节数与 FlowID——BytesSent/FlowsCount 计数源补齐（此前
// 恒零，进度监控不可用）。
func (e *Engine) OnPacketWritten(taskID, flowID string, nbytes int) {
	e.taskMu.Lock()
	entry, ok := e.taskStore[taskID]
	if !ok {
		e.taskMu.Unlock()
		return
	}
	entry.writtenPackets++
	// P2-⑤：TaskStats 原是死结构（无任何累计点）——实发包数在此激活，
	// 完成通知与 progress 聚合才有非零 stats。
	entry.status.Stats.PacketsSent++
	entry.status.Stats.BytesSent += int64(nbytes)
	if entry.flowsSeen == nil {
		entry.flowsSeen = make(map[string]struct{})
	}
	if flowID != "" {
		entry.flowsSeen[flowID] = struct{}{}
	}
	entry.status.Stats.FlowsCount = len(entry.flowsSeen)
	// CurrentPPS/BPS：起跑以来均值（第14轮 B2：此前无计数源恒零）。逐包
	// 计算成本可忽略；"瞬时速率"窗口化留待后续（有均值已可监控）。
	if st := entry.status; !st.StartedAt.IsZero() {
		elapsed := time.Since(st.StartedAt).Seconds()
		if elapsed > 0 {
			st.Stats.CurrentPPS = float64(st.Stats.PacketsSent) / elapsed
			st.Stats.CurrentBPS = float64(st.Stats.BytesSent) * 8 / elapsed
		}
	}
	// Skip further processing for stopped tasks
	if entry.status.Status == "stopped" {
		e.taskMu.Unlock()
		return
	}
	if entry.totalConfigs > 0 && entry.writtenPackets+entry.errorPackets >= entry.totalConfigs {
		// All planned configs accounted for. If any build failed, the task
		// cannot be reported completed: fail it with the first error.
		if entry.errorPackets > 0 {
			e.taskMu.Unlock()
			e.FailTask(taskID, fmt.Sprintf("packet build failed: %s", entry.firstBuildErr))
			return
		}
		entry.status.Status = "completed"
		entry.status.Progress = 100
		entry.status.CompletedAt = time.Now()
		entry.cancel()
		// Snapshot stats under the lock: the callbacks below run unlocked and
		// a concurrent OnPacketWritten would otherwise race this read
		// (-race: write at OnPacketWritten vs read here).
		finalStats := *entry.status
		delete(e.taskStore, taskID)
		delete(e.layerPlanners, taskID)
		e.taskMu.Unlock()
		e.cleanupTaskRateLimiters(taskID)
		// P2-⑤：最后一批包直接走完成路径，不经中间 progress 分支（那里的
		// OnProgress 只在 store 内触发）——终态 100% + stats 在这里补一次
		// 通知（handler 侧 progress>=100 绕过节流落库），否则完成任务永远
		// 查不到实发统计。
		if e.OnProgress != nil {
			e.OnProgress(taskID, 100, finalStats.Stats)
		}
		zap.L().Info("task completed (pipeline drained)", zap.String("task_id", taskID))
		if e.OnTaskComplete != nil {
			e.OnTaskComplete(taskID)
		}
		return
	}
	// Calculate intermediate progress and notify
	if entry.totalConfigs > 0 {
		newProgress := float64(entry.writtenPackets) / float64(entry.totalConfigs) * 100
		oldProgress := entry.status.Progress
		// Only notify when progress changes by at least 1%
		if newProgress-oldProgress >= 1.0 || newProgress == 100 {
			entry.status.Progress = newProgress
			// Snapshot under the lock — see the finalStats note above.
			interimStats := entry.status.Stats
			e.taskMu.Unlock()
			if e.OnProgress != nil {
				e.OnProgress(taskID, newProgress, interimStats)
			}
			return
		}
	} else if entry.timeBudget > 0 {
		// R8 附带观察：时间模式 drain 前 totalConfigs 未知——进度按
		// elapsed/budget 映射（1% 步进），进度条全程可用而非恒 0 跳 100。
		if st := entry.status; !st.StartedAt.IsZero() {
			elapsed := time.Since(st.StartedAt)
			newProgress := elapsed.Seconds() / entry.timeBudget.Seconds() * 100
			if newProgress > 99 {
				newProgress = 99 // 终态 100 由完成路径补发，中途封顶防虚标
			}
			oldProgress := st.Progress
			if newProgress-oldProgress >= 1.0 {
				st.Progress = newProgress
				interimStats := st.Stats
				e.taskMu.Unlock()
				if e.OnProgress != nil {
					e.OnProgress(taskID, newProgress, interimStats)
				}
				return
			}
		}
	}
	e.taskMu.Unlock()
}

// FailTask marks a task as failed.
func (e *Engine) FailTask(taskID string, errMsg string) {
	e.taskMu.Lock()
	entry, ok := e.taskStore[taskID]
	if !ok {
		e.taskMu.Unlock()
		return
	}
	// A stopped task is already terminal: StopTask set the user-visible
	// "stopped" status and CompletedAt. Do NOT overwrite it with "failed"
	// when the draining pipeline reports "task cancelled" after a stop -
	// otherwise every user-initiated stop lands in "failed" state. Mirrors
	// the OnPacketWritten "stopped" guard.
	if entry.status.Status == "stopped" {
		e.taskMu.Unlock()
		return
	}
	entry.status.Status = "failed"
	entry.status.Error = errMsg
	entry.status.CompletedAt = time.Now()
	entry.cancel()
	delete(e.taskStore, taskID)
	delete(e.layerPlanners, taskID)
	e.taskMu.Unlock()
	e.cleanupTaskRateLimiters(taskID)

	zap.L().Info("task failed", zap.String("task_id", taskID), zap.String("error", errMsg))

	if e.OnTaskFailed != nil {
		e.OnTaskFailed(taskID, errMsg)
	}

	if e.OnTaskComplete != nil {
		e.OnTaskComplete(taskID)
	}
}

// OnPacketBuildError records a packet that failed to build for a task. The
// PacketWorker drops failed packets and never calls OnPacketWritten, so a
// build failure must be accounted for separately: once every planned config
// is accounted for (written + failed), the task can no longer progress and
// is failed with the first build error. Without this, a single failed packet
// wedges the task in "running" forever (completion waited only on
// writtenPackets >= totalConfigs).
func (e *Engine) OnPacketBuildError(taskID string, err error) {
	e.taskMu.Lock()
	entry, ok := e.taskStore[taskID]
	if !ok {
		e.taskMu.Unlock()
		return
	}
	// A stopped task is already terminal (StopTask set "stopped"); do not
	// record or fail it. Mirrors the OnPacketWritten/FailTask stopped guard.
	if entry.status.Status == "stopped" {
		e.taskMu.Unlock()
		return
	}
	entry.errorPackets++
	if entry.firstBuildErr == "" {
		entry.firstBuildErr = err.Error()
	}
	if entry.totalConfigs > 0 && entry.writtenPackets+entry.errorPackets >= entry.totalConfigs {
		e.taskMu.Unlock()
		e.FailTask(taskID, fmt.Sprintf("packet build failed: %s", entry.firstBuildErr))
		return
	}
	e.taskMu.Unlock()
}

// GetTaskStatus returns a snapshot of the task's status (D-ENG-2: value copy
// under the lock — the returned pointer does NOT alias the live entry, so
// callers may read it after unlocking without racing OnPacketWritten's
// stat mutations; see eng2_hammer_test.go for the regression gate).
func (e *Engine) GetTaskStatus(taskID string) (*TaskStatus, error) {
	e.taskMu.RLock()
	defer e.taskMu.RUnlock()

	entry, ok := e.taskStore[taskID]
	if !ok {
		return nil, fmt.Errorf("task not found: %s", taskID)
	}
	snapshot := *entry.status
	return &snapshot, nil
}

// RangeTaskStore iterates over all tasks in the store and calls fn for each
// with a per-entry snapshot (D-ENG-2, same contract as GetTaskStatus — the
// callback's pointer does not alias the live entry). If fn returns false,
// iteration stops.
func (e *Engine) RangeTaskStore(fn func(id string, status *TaskStatus) bool) {
	e.taskMu.RLock()
	defer e.taskMu.RUnlock()

	for id, entry := range e.taskStore {
		snapshot := *entry.status
		if !fn(id, &snapshot) {
			return
		}
	}
}

// ActiveTaskCount returns the number of active tasks.
func (e *Engine) ActiveTaskCount() int {
	e.taskMu.RLock()
	defer e.taskMu.RUnlock()
	return len(e.taskStore)
}

// GetPackets retrieves packets from the buffer.
func (e *Engine) GetPackets(count int, mode string) [][]byte {
	if e.buffer == nil {
		return nil
	}
	return e.buffer.Get(count, mode)
}

// GetBufferStatus returns the buffer status.
func (e *Engine) GetBufferStatus() map[string]interface{} {
	if e.buffer == nil {
		return nil
	}
	return e.buffer.Status()
}

// SetClassRateLimit sets the rate limit for a class. bps is in bits/second
// (networking convention: "1M" = 1 Mbps). The token bucket consumes bytes per
// packet, so convert bits/s to bytes/s here. Without this conversion the bucket
// would treat bps as bytes/s and the actual wire rate would be 8x the configured
// value (e.g. "1M" -> 8 Mbps instead of 1 Mbps).
func (e *Engine) SetClassRateLimit(classID string, bps int64) {
	rateBytesPerSec := bps / 8
	if rateBytesPerSec < 1 {
		// Guard against truncation to zero: rate=0 means unlimited in the
		// token bucket, which would silently disable limiting for tiny bps.
		rateBytesPerSec = 1
	}
	limiter := NewTokenBucket(rateBytesPerSec, 65536)
	e.rateMu.Lock()
	e.rateLimiters[classID] = limiter
	e.rateMu.Unlock()
}

// GetRateLimiter returns the rate limiter for a class.
func (e *Engine) GetRateLimiter(classID string) *TokenBucket {
	e.rateMu.RLock()
	defer e.rateMu.RUnlock()
	return e.rateLimiters[classID]
}

// getOrCreateFlowCounter returns the shared flow counter for a parent task,
// creating it on first access. Used by task-level "flows" ceilings: each
// strategy's processTask increments this counter and stops generating flows
// once the task-level total is reached.
func (e *Engine) getOrCreateFlowCounter(parentTaskID string) *int64 {
	e.rateMu.Lock()
	defer e.rateMu.Unlock()
	if c, ok := e.flowCounters[parentTaskID]; ok {
		return c
	}
	var v int64
	e.flowCounters[parentTaskID] = &v
	return &v
}

// getOrCreatePacketCounter returns the shared packet counter for a parent
// task, creating it on first access. Used by task-level "packets" ceilings
// (D-REQ-1 批 1): each engine task claims one slot per forwarded config and
// stops once the task-level total is reached (first ceiling wins).
func (e *Engine) getOrCreatePacketCounter(key string) *int64 {
	e.rateMu.Lock()
	defer e.rateMu.Unlock()
	if c, ok := e.packetCounters[key]; ok {
		return c
	}
	var v int64
	e.packetCounters[key] = &v
	return &v
}

// acquireTaskGate blocks until an in-flight slot is free or ctx is done.
// Returns false when ctx fired (generation stops; slot not held). No gate
// (non-quota tasks) → always true, pass-through.
func (e *Engine) acquireTaskGate(key string, ctx context.Context) bool {
	e.rateMu.RLock()
	gate, ok := e.taskGates[key]
	e.rateMu.RUnlock()
	if !ok {
		return true
	}
	select {
	case gate <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// releaseTaskGate returns one in-flight slot (after write accounting).
func (e *Engine) releaseTaskGate(key string) {
	e.rateMu.RLock()
	gate, ok := e.taskGates[key]
	e.rateMu.RUnlock()
	if ok {
		select {
		case <-gate:
		default:
		}
	}
}

// CleanupTaskFlowControl removes the parent rate-limiter bucket and shared
// flow/packet counters for a parent task, plus any leftover child buckets (safety
// net). Called by the task handler once ALL strategies of a parent task have
// finished (completed/failed/stopped), so the rateLimiters/flowCounters maps
// don't grow unbounded over the engine lifetime.
func (e *Engine) CleanupTaskFlowControl(parentTaskID string) {
	e.rateMu.Lock()
	defer e.rateMu.Unlock()
	delete(e.rateLimiters, parentTaskID)
	delete(e.flowCounters, parentTaskID)
	delete(e.packetCounters, parentTaskID)
	delete(e.taskGates, parentTaskID)
	// Child buckets are keyed "parentTaskID-strategyID"; sweep any leftovers.
	prefix := parentTaskID + "-"
	for k := range e.rateLimiters {
		if strings.HasPrefix(k, prefix) {
			delete(e.rateLimiters, k)
		}
	}
}

// getProcessCPUTime returns user+system CPU time accumulated by this process.
func getProcessCPUTime() (time.Duration, error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, err
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), nil
}

// GetCPUUsage returns process CPU usage as a percentage of one core since
// engine start (0-100 means one core fully busy; multi-core busy may exceed 100).
func (e *Engine) GetCPUUsage() float64 {
	if e.startWallClock.IsZero() {
		return 0
	}
	cur, err := getProcessCPUTime()
	if err != nil {
		return 0
	}
	elapsed := time.Since(e.startWallClock)
	if elapsed <= 0 {
		return 0
	}
	cpuTime := cur - e.startCPUTime
	return float64(cpuTime) / float64(elapsed) * 100.0
}

// SetMaxTasks sets the cap on concurrently active tasks (0 = unlimited).
func (e *Engine) SetMaxTasks(n int) {
	if n < 0 {
		n = 0
	}
	e.maxTasks.Store(int64(n))
}

// TaskCtx returns the task's derived context (deadline/cancel aware), nil if
// unknown. D-PERF-2：限速/pacer 等待用任务 ctx 替代引擎 ctx，使任务级 time
// 截止可打断限速等待。
func (e *Engine) TaskCtx(taskID string) context.Context {
	e.taskMu.RLock()
	defer e.taskMu.RUnlock()
	if entry, ok := e.taskStore[taskID]; ok {
		return entry.ctx
	}
	return nil
}

// TaskCtxFor resolves the task ctx from packet metadata (task_id key).
func (e *Engine) TaskCtxFor(metadata map[string]interface{}) context.Context {
	if id, ok := metadata["task_id"].(string); ok {
		return e.TaskCtx(id)
	}
	return nil
}

// activeTaskCount returns the number of tasks currently in the store.
func (e *Engine) activeTaskCount() int {
	e.taskMu.RLock()
	defer e.taskMu.RUnlock()
	return len(e.taskStore)
}

// GetStats returns engine statistics.
func (e *Engine) GetStats() map[string]interface{} {
	stats := map[string]interface{}{
		"running": e.running.Load(),
	}

	// Config worker stats
	var configPackets, configTasks, configErrors int64
	for _, w := range e.configWorkers {
		s := w.GetStats()
		configPackets += s.PacketsGenerated
		configTasks += s.TasksProcessed
		configErrors += s.Errors
	}
	stats["config_workers"] = map[string]interface{}{
		"packets": configPackets,
		"tasks":   configTasks,
		"errors":  configErrors,
	}

	// Packet worker stats
	var packetPackets, packetErrors int64
	for _, w := range e.packetWorkers {
		s := w.GetStats()
		packetPackets += s.PacketsGenerated
		packetErrors += s.Errors
	}
	stats["packet_workers"] = map[string]interface{}{
		"packets": packetPackets,
		"errors":  packetErrors,
	}

	// Output worker stats
	var outputPackets, outputErrors int64
	for _, w := range e.outputWorkers {
		s := w.GetStats()
		outputPackets += s.PacketsGenerated
		outputErrors += s.Errors
	}
	stats["output_workers"] = map[string]interface{}{
		"packets": outputPackets,
		"errors":  outputErrors,
	}

	// Buffer status
	stats["buffer"] = e.GetBufferStatus()

	return stats
}

// IsRunning returns true if the engine is running.
func (e *Engine) IsRunning() bool {
	return e.running.Load()
}

// SetFatalError sets a fatal error.
func (e *Engine) SetFatalError(err error) {
	e.fatalError.Store(err)
}

// GetFatalError returns the fatal error if any.
func (e *Engine) GetFatalError() error {
	if v := e.fatalError.Load(); v != nil {
		return v.(error)
	}
	return nil
}
