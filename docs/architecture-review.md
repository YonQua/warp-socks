# 架构审查与局部重构

本轮依据工作区源码、锁定依赖和本地测试。覆盖启动编排、协议入口、出口组合、DNS、IP 栈、传输生命周期、状态持久化及构建配置；不等同于所有输入的协议合规审计或线上性能验收。已有驱动背压修改继续保留。

## 架构与数据流

```mermaid
flowchart TD
    A[CLI / AppConfig] --> S[Supervisor]
    S --> L[mixed 常驻监听]
    S --> V[准备并验证出口]
    V --> W[watch 发布 Outbound]
    W --> E[按请求获取出口]
    L --> P[SOCKS4 / SOCKS5 / HTTP]
    P --> E
    E --> O[Outbound TCP / Datagram]
    O --> G[WireGuard: DNS + smoltcp + BoringTun + UDP]
    O --> Q[MASQUE H3: DoH + CONNECT + Quinn]
    O --> R[地区出口: smoltcp + H2 + Psiphon SSH + 基础 WARP]
    S --> H[真实出口探测 / 终止通知]
    H --> I[异常复核与备用预热]
    I --> V
    I --> W
```

- 监听常驻。所有监听器共用 64 个业务名额，满载时最多 8 个接入任务等待 10 毫秒，等待期间不拨号。业务名额覆盖协议处理和转发，处理结束后先释放名额再记录错误。
- SOCKS 解析请求后等待出口，普通 HTTP 每条消息重新选择，CONNECT 和 Upgrade 随连接绑定出口。
- `supervisor/policy` 决定首选协议与竞速延迟，`prepare` 构建并验证候选。只有发布成功的 WireGuard 出口才提交端点快照。
- Trace 请求异常后经独立 HTTPS 目标复核。连续双失败达到阈值且备用已就绪时软切换，旧代最多排空 30 秒。身份失效、复核窗口耗尽、后端终止或无就绪备用时硬撤销当前代。更早进入排空的连接保持各自的截止时间。
- 协议模块负责握手、回复和 HTTP 消息边界；`relay` 负责 CONNECT 字节转发和半关闭排空。
- `Outbound` 隔离业务协议与出口。WireGuard/H2 共用 `outbound/ip.rs`，H3 有独立 DNS/开流/重连预算。
- `Net` 持有 reactor，socket 持有共享 reactor 引用；socket handle 析构释放表项。设备由单 reactor 驱动，避免拆分 BoringTun 状态所有权。
- H2 用有界 packet channel 连接网络栈与收发任务；H3/Psiphon 用 duplex 桥接字节流，返回流负责取消后台任务。两种流的 EOF 契约不同，不能仅为消除表面重复合并。
- 注册和 endpoint 历史持久化；健康心跳仅表示最近成功探测，Docker 不执行恢复决策。

## 当前模块边界

以下列出主链路的文件。公开导入路径由原模块保留。

```text
src/
├── supervisor.rs                 进程、监听和退出信号
├── supervisor/
│   ├── recovery.rs               管理出口代次、备用接管、协议历史和地区缓存
│   ├── policy.rs                 根据结果和时间计算协议顺序与冷却
│   ├── race.rs                   串行回退、延迟竞速和结果分类
│   └── prepare/
│       ├── mod.rs                构建候选并验证 WARP 身份
│       ├── credentials.rs        加载和首次注册
│       ├── region.rs             地区候选与完整链路验证
│       └── wireguard.rs          串行端点、身份许可和待提交快照
├── health/{probe,monitor,recovery,heartbeat}.rs
├── egress.rs                     代际发布与请求等待
├── mixed.rs                      监听及协议分发
├── socks4.rs、socks5.rs、http_proxy.rs、relay.rs
├── socks5/udp.rs                 UDP 会话、目标路由和 worker
├── outbound/contract.rs          Outbound、Host、Connected、Stream、Datagram
├── dns.rs                        解析入口和错误分类
└── dns/{wire,cache,udp}.rs       编解码、缓存与在途协调、隧道传输
```

- 每次运行创建一个 Recovery。普通模式直接发布基础出口，地区模式额外保留最终出口。PreparedRoute 发布时消费待提交快照，运行中的 Route 保留 WG 端点以便失效时冷却。发布后才写入 WireGuard 快照。取消候选不会执行提交。
- OutboundBuilder 随 Supervisor 存活。WireGuard 许可转交给隧道，直到设备释放。竞速仅在已有凭据且处于普通模式时启用。LocalSetup 错误不计入网络冷却。
- 健康监测通过 StandbyRequest 请求预热或取消，终止时返回 Loss。Recovery 统一管理备用拨号和切换。备用已终止的事件优先于主出口失效，主出口事件优先于备用拨号完成。正在进行的备用拨号可交给恢复循环继续使用。
- Net 持有独立的 DNS 缓存。只有 UDP 查询模块需要调用 Net。DoH 和 UDP 共享报文编解码与在途协调，各自保留结果缓存、否定答案、键和淘汰规则。

## 入口容量验证（2026-12-25）

服务端使用 ARM64 Docker release 构建，限制为 0.5 CPU、256 MiB。通过 IPv4 和 IPv6 回环访问 SOCKS5，使用本地回显出口。基线为本轮接入调整前的工作区。下表的延迟取各轮成功请求 P95 的中位数。

| 场景 | 基线 | 调整后 |
| --- | ---: | ---: |
| 独立客户端，64 并发 RST 后立即重连，失败数 | 823 / 40960 | 0 / 40960 |
| 独立客户端，64 并发正常关闭 | 2.287 ms | 2.251 ms |
| 独立客户端，64 并发 RST 后间隔 3 ms | 2.890 ms | 2.860 ms |
| 客户端与服务端共享 CPU 配额，64 并发 RST 后间隔 3 ms，失败数 | 166 / 122880 | 3 / 122880 |
| 同一共享配额场景，成功请求延迟 | 12.349 ms | 23.554 ms |

仅增加等待仍有 492 / 40960 次立即重连失败。接入任务进入等待时让出一次调度机会，允许旧连接处理关闭事件。共享配额下的突发场景未达到 P95 增幅不超过 10% 的目标。以上数据只覆盖代理入口，不代表真实 WARP 隧道的恢复时延。

## 历史审查记录（2026-10-31）

| 优先级 | 位置 | 证据与影响 | 本轮处理 |
| --- | --- | --- | --- |
| 高 | `outbound/masque/doh.rs::read_http_response` | 接受任意 Content-Length，持续增长 body；外层超时限制时长，不限制期间内存增长 | 报告待修；大小限制会改变异常响应行为，单独设计与验证 |
| 中 | `outbound/ip.rs::connect_first` 与 `compose.yaml` | 每业务域名连接可有 4 个在途 TCP socket，每个 RX+TX 为 512 KiB；64 业务连接对应约 128 MiB 的候选缓冲，尚不含协议、基础隧道、队列和运行时 | 容量推导，不是已测 OOM；先采集 RSS/候选并发峰值再调整预算 |
| 中 | `outbound/masque/qpack.rs` 原整数编码 | 大整数分支逐 bit shift 却每次输出一个 byte；2^30 临时复现得到 57 字节而非 8。H2 另有只覆盖小范围的编码器 | 统一使用已锁定 `quinn-proto::coding::Codec`；当前实际帧长度域字节保持一致，潜在大值错误得到修正 |
| 中 | `dns.rs` / `outbound/masque/doh.rs` | 缓存命中/淘汰、大小写和地址族策略不一致；没有同名查询合并。冷缓存并发可能重复解析 | 不直接合并两个缓存：返回值与否定结果契约不同；先验证重复查询规模 |
| 中 | `tunnel.rs::handshake/pump_once/tick/try_tick` | 启动与运行期各自解释 BoringTun 输出；握手 timeout 从 decoy 和首次发送之后计时，只有上层 120 秒预算覆盖完整准备过程 | 保留行为；后续先定义“握手超时”是否包含 decoy，再考虑共用驱动 |
| 低 | `registration/masque.rs` | 手工复制全部字段，新增字段容易遗漏；“浅克隆”注释不准确 | 使用 derive(Clone)，保留字段值和序列化格式 |
| 低 | `masque::drain_upload` | 每次读取都构造新 DATA frame Vec；每帧重新分配并复制负载 | 复用每流帧缓冲；保留一次负载复制和一次 write_all，避免未经测量地改写为两次发送 |
| 低 | `appconfig.rs` / `health/probe.rs` / `socks5.rs` / `outbound/ip.rs` | 注释仍描述旧 40 秒恢复估计、经 SOCKS 健康探测、边缘直接解析、TCP 使用 UDP 解析 helper | 修正文案，运行逻辑不变 |

## 历史方案与后续工作

保留“Supervisor 管生命周期、协议入口管消息、Outbound 管拨号、Net 管 IP 驱动”的四层结构。它与实际资源寿命一致，没有必要引入通用插件框架、统一重试器或新的任务管理器。

本轮局部重构：

1. 将真正相同的 QUIC 整数编码归属于 `masque/varint.rs`，只包装现有 Quinn API；QPACK 前缀整数仍归 QPACK，不能混用。
2. 每流按需增长并复用 DATA frame 缓冲，不引入全局池或共享锁；代价是活跃流保留峰值容量直到释放，最大业务负载为 64 KiB。
3. 用语言派生机制维护克隆，避免镜像字段清单。
4. 保留上一轮 reactor 的单设备、有界队列和独立收发轮询契约；不为减少代码删除流控或退出逻辑。

后续独立工作项：

1. 给 DoH HTTP 响应定义明确大小和分帧契约，临时验证超长 Content-Length、截断、分块响应。
2. 在目标 ARM/cgroup 环境测量并发拨号、TLS/QUIC、诊断计数的 CPU/RSS；依据数据决定容量预算，不能凭文件大小宣称瓶颈。
3. 整理握手总预算及启动/运行计时语义，再统一 BoringTun 输出处理；这会涉及行为契约，不能夹带进等价重构。

## DNS 查询合并与取消

每个出口独立合并在途查询。同一批请求共享结果或错误，各自保留截止时间。最后一个请求取消时释放查询资源。

- 隧道内 UDP DNS 按服务器、域名和记录类型合并。WireGuard 的 UDP 目标优先取首个 A 地址，A 不可用时再取 AAAA。若 UDP 提前返回，仍等待 AAAA 的 TCP 请求沿用原查询的 socket、查询 ID 和重试时间。
- MASQUE DoH 按域名合并，执行者取消后由等待者重新发起查询。

## 验证与边界

- 本地现有 73 项测试覆盖格式编码、DNS、地址族选择、socket 回收、UDP worker 生命周期等；不等于完整代理入口与远端协议验收。
- 临时副本 `/private/tmp/warp-driver-20261031` 保留驱动故障复现及协议边界验证，不向仓库添加维护测试。
- 整数验证覆盖 1/2/4/8 字节边界、截断和尾随数据；0..65536 编码逐值对照旧有效域规则。
- DATA frame 验证覆盖长度边界、连续复用及缓冲指针稳定；证明无逐帧重新分配，不证明实际吞吐提升。
- 未升级依赖、未改部署配置、未连接生产设备；WARP/H2 端到端和现场故障根因仍待线上证据。
