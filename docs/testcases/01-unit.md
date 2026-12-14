# 单元测试

单元测试都放在 `ctest` 里。`testcases/` 下的两组测试直接包含 `anliu.c`，因此可以检查内部状态。判定标准：

- Release 与 Sanitizer 两种构建下，`ctest` 都全部通过；
- 输出中没有 `FAIL` 行。

`testcases/main.c` 的结果由种子决定：环境变量 `ANL_TEST_SEED` 不设时使用默认种子。下面三个环境变量用来缩小范围：

- `ANL_TEST_ONLY=子串`：只运行调用文本含该子串的测试；可用 `|` 分隔多个子串，参数也参与匹配（例如 `ANL_TEST_ONLY='fec_capacity_recovery(10)'`）；
- `ANL_TEST_TRACE=1`：在每个测试前打印当时的随机数状态；
- `ANL_TEST_RND=状态`：从打印出的状态开始回放（`test_fec_capacity_recovery` 例外：它从本次运行的种子重新取随机数，回放它用 `ANL_TEST_SEED=<种子> ANL_TEST_ONLY=fec_capacity_recovery`）。

## CTest

| 编号 | CTest 名称 | 程序 | 内容 | 预期 |
|---|---|---|---|---|
| UT-01 | `anliu.unit` | `testcases/main.c` | 协议单元测试，见下表 | 默认种子没有 `FAIL` |
| AT-01 | `anliu.attack` | `testcases/attack_main.c` | 不持有 PSK 的路径上攻击者：重放、反射、伪造、篡改、可塑性、注入、认证前模糊、不放大 | 没有被接受的伪造数据报 |
| DG-01 | `anliu.fec_accounting` | `bench/test_fec_diag.c` | FECCOST 核算：丢失、重传、FEC 路径 | 字节核算平衡 |
| DG-02 | `anliu.tx_accounting` | `bench/test_tx_diag.c` | pacing 令牌与输出字节的核算（只在 Linux 上注册） | 断言通过 |
| DG-03 | `anliu.media_workload` | `bench/test_media_workload.c` | 相同种子产生相同的媒体负载，与协议、端点角色、定时器批次无关（只在 Linux 上注册） | 帧序列相同 |
| DG-04 | `anliu.comparison_validation` | `tools/realnet/srt/test_cmp_checks.py` | 实网对比轮次的有效性检查（离线；找到 Python3 时注册） | 通过 |
| FZ-00 | `anliu.fuzz_peer_smoke` | `tools/fuzz/fuzz_peer.c` | libFuzzer 运行 2 万次，固定种子（只在 Clang 且 `-DANLIU_BUILD_FUZZERS=ON` 时有） | 没有崩溃，没有违反不变量 |

## `testcases/` 的内容（UT-01）

按主题分组列出（不是运行顺序：`test_sid_churn(10, 4000)` 最先运行，`test_fuzz` 在 `test_start_absent` 之后）。`test_fec_capacity_recovery` 从本次运行的种子开始取随机数，不受前面测试的影响。新测试加在 `test_fec_buffers_release` 之后（目前是 `test_echo_clock_rate`），以免扰动它之前各测试的随机序列。

| 组 | 测试 | 检查什么 |
|---|---|---|
| 基础与线上格式 | `test_kat` `test_demux` `test_output_rewrite` `test_wire_v1_wrap` `test_seg_size` | 已知答案、按 conv 分流、输出回调原地改写明文头、ts / sn 回绕、段长度上限 |
| 可靠流与半可靠流 | `test_default_stream` `test_reliable` `test_semi` `test_window_reopen_loss` `test_handle_lifetime` | 有丢包和无丢包时的完整性与顺序、窗口重开、句柄生命周期 |
| 内存分配器 | `test_allocator` | anl_config 里的分配器按连接使用并带 alloc_user；anl_release 后全部归还；只设一个函数时拒绝创建；anl_create 中途分配失败不留残余 |
| 安全与健壮性 | `test_reflect` `test_replay` `test_violation` `test_default_violation` `test_fuzz` | 反射、重放窗口（pn）、违规段导致流重置；默认流只丢弃违规段，不会被结束；随机段 |
| 流的生命周期 | `test_close_notify` `test_close_confirm` `test_close_confirm_lost_replies` `test_semi_close` `test_stream_lifecycle` `test_sid_lifecycle` `test_sid_hold` `test_sid_churn` `test_accept_limits` `test_max_streams` | CLOSE 一直重发到收到 RST（含断网后连续四次确认丢失）；两端计数一致；sid 不复用、保留期；接受上限；64 个流 |
| 调度与 pacing | `test_pacing` `test_pacing_unmeasured` `test_priority` `test_review_scheduler` `test_review_timers` `test_review_backlog` | 加权轮询的额度、按优先级调度、时钟回绕时的定时器、积压计数 |
| 媒体语义 | `test_key_sender_purge` `test_key_kept` `test_key_slow_path` `test_video_frames` `test_key_receiver_discard` `test_receiver_deadline_default` `test_receiver_skip_ack_fragments` `test_rcv_skip_clears_fwd` `test_rcv_hole_echo` `test_echo_clock_rate` | drop_until_key、关键帧不按 max_age 放弃（慢路径上关键帧送达）、接收端缺口等待的默认值（max_age 的 3/5）、跳过补不回的缺口；对端时钟偏快时 echo RTT 不漂移（`clock_ppm`） |
| FEC | `test_fec_*`、`test_capacity_clear_window`、`test_capacity_recovery_replay`、`test_latency_rtt`、`test_report_late_clock`、`test_review_gf_tables` | 自动 FEC 的门、预算、丢失估计、容量门、伪修复；容量退出窗口中的关键帧/ACK 相位差、丢失、过期、排队、限速器、时钟回绕和采样间隔；固定种子 1 / 10% 与 8 / 15% 的恢复；缓存释放（DESIGN 8.7）；GF 表 |
| 拥塞控制 | `test_start_rate` `test_bbr_*` `test_tiny_rtt` `test_target_rate*` `test_delay_report` `test_rtt_stale_ack` `test_start_absent` `test_cc_radio_jitter` `test_rto_spurious` `test_repaired_datagrams` `test_min_rtt_idle` | 起步、交付窗口、应用受限、限速器检测、目标码率（稀疏、突发的发送源与换路径：`test_target_rate_paths`，`testcases/target_rate.c` 的 23 项）；无线抖动加 ACK 丢失时的窗口（ACK 聚合余量）、对端已有的超时重传不计丢失（DUP）、唤醒空闲无线时的 RTT 样本不刷新 min_rtt；深缓冲的短路径降速 20 倍时估计跟随（`test_bbr_slowdown`） |
| 断网与判死 | `test_outage` `test_rack_repeat_backoff` | 断网恢复；RACK 反复判丢的可靠重传要退避，不能在对端还在应答时判死 |
| 报告与送达计量 | `test_report_rx_bytes` `test_report_rx_count` `test_bbr_policer_reports` `test_bbr_report_intervals` `test_report_epoch_wrap` `test_report_capacity_recovery` | REPORT 的 `rx_bytes`：只用对端时间更新的报告推进，乱序、重复、丢失与回绕；无丢包时接收计数等于 `sent_wire`；限速器检测用报告速率（覆盖不足时按 ACK）、一次重测；报告缺失、跨变速的迟到快照、短 REPORT 被跳过；浅 FIFO 的容量恢复（种子 9、10） |

新增测试时，在对应的组里加上它的名字。

### 报告送达计量与容量恢复回归的补充说明

`test_bbr_report_intervals` / `test_report_epoch_wrap` 检查报告缺失、跨变速的迟到快照、恢复报告和发送端时间戳回绕；REPORT 固定 22 字节，更短的 REPORT 与其它过短的控制段一样跳过，同一数据报里其后的段照常处理。

`test_report_capacity_recovery` 固定覆盖种子 10 / 10% 与种子 9 / 15% 的浅 FIFO 容量恢复，不放宽原有恢复断言。扩展扫描 `ANL_TEST_SEED=1..25 ANL_TEST_ONLY=fec_capacity_recovery` 时，种子 7 / 10% 仍有基线同样的最终 10 秒内 626 ms shortage 失败，必须单独记录，不能声称整个多种子扫描全通过。

2026-10-10 后续修复改用完整窗口判断容量退出，新增 `test_capacity_recovery_replay` 覆盖种子 1 / 10% 和 8 / 15%。相对 `f6c6250`，种子 1..100、每种子 0 / 5 / 10 / 15% 的容量恢复扫描从 7 个失败种子降为 0，原有恢复断言未改变。整轮种子 1..24 仍在 17、18、21 上失败，不能把容量恢复扫描通过写成所有多种子单元测试通过。

`test_close_confirm_lost_replies` 在单向断网后确定性地丢掉连续四次关闭确认，验证后续重试能够完成关闭、释放双方槽位且连接存活。原 `test_close_confirm` 的 20 s 随机测试预算保持不变：种子 18 的四次 RST 连续丢失会超出此预算，这个失败仍需记录。

`test_fec_gate_finite_flight` 回放种子 17 无报告音频，以及种子 18、21 视频子场景入口的固定随机状态。保持原发送时长、丢包和固定窗口统计，另在停止生成后继续运行双方，观察尾帧。音频检查硬丢包证据到开门的响应时间、开门后持续保护，以及完整帧数核算；视频要求 243 帧全部交付，且每帧从生成到交付均不超过原 FEC deadline。逐帧校验内容、顺序与跳帧计数。观察尾帧前后保存/恢复随机状态，新用例放在原用例之后，不改变原测试的随机路径或断言。补充诊断通过不代表原来的固定窗口检查通过。

## Sanitizer 构建（SAN-01）

```sh
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DANLIU_ENABLE_SANITIZERS=ON
cmake --build build-asan -j && (cd build-asan && ctest --output-on-failure)
```

通过规则：

- 全部通过；
- 没有 ASan、UBSan 或 LeakSanitizer 报告。

## 编译警告（SAN-02）

在 Release 构建的输出中查找 `warning`，与基线比较。通过规则：`anliu.c`、`testcases/`、`testcases/attack_main.c` 没有新增警告。

`bench/` 的比较工具在 GCC 13 下已有警告，不计入：`bench.c` 1033..1036 行的 `-Wmaybe-uninitialized`（经 `capacity_step.c`、`media_loss.c` 包含各出现一次）和 `capacity_step.c` 31 行的 `-Wmissing-field-initializers`。

## 模糊测试（FZ-01，代理）

做法见 [tools/fuzz/README.md](../../tools/fuzz/README.md)：用 Clang 构建，先用 `anl_fuzz_seeds` 生成种子，再运行 `anl_fuzz_peer -max_total_time=1800 -jobs=4 -workers=4 corpus`。

通过规则：

- 没有 `crash-*`、`leak-*`、`timeout-*` 文件；
- 没有 `abort`（违反不变量时会 abort）。

改动解析器或段的处理时必须做。
