# n42-c

C++20 节点开发计划，2026-12-25。当前只提供 Profile 1 规则库和测试。尚不能启动节点。

## 构建与验证

需要 CMake ≥ 3.20、C++20 和 Boost 头文件，另需 OpenSSL ≥ 3.2 的 libcrypto 提供 KECCAK-256。

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build -V
```

独立检出运行 rules。配置时若同级有 n42-ra/testdata/profile-views.txt，还会运行 shared_views。同目录的 profile-headers.txt 启用 shared_headers。
验收要求三项都通过。参考版本为 N42-rs b94ac8de8、N42-gov5 829708224、n42-26 056bac24、n42-ra b1a8a2cc9。
协议以 N42-rs/docs/MIXED_PRODUCTION_STANDARD.md 和修订为准。以 gov5 向量核对字节，分歧先保留失败用例。

## 开发顺序与验收

1. **已验证的规则**。A15 出块者、A18 纪元、A22 超时轮换通过 V7 的 191、23、50 条用例。B14 读取父头 gasUsed，测试目标值、涨跌、舍入和溢出。V7 调度兼容零任期，创世入口仍须拒绝零任期和零纪元长度。
2. **离线验证 N42 链头（进行中）**。已解析 24 字段规范 RLP，核对创世和前两块的 Keccak、父哈希、高度、固定 gasLimit、时间网格和 B14。共享样本 3 条有效、15 条拒绝。links 依赖已验证的父头。尚未验证其余 11 条涉及签名、证书、出块者、时钟与区块体的样本。下一步由 genesis JSON 复算配置摘要、分配状态根和创世哈希。
3. **N42 执行层**。评估复用 evmone/EVMC 的分叉覆盖和许可证。按 Profile 1 重放交易、系统调用、奖励和手机注册表。按写入顺序提交 QMDB。逐块对照 gov5 的 gas、收据、状态根和下一头的延迟字段。重启重放结果须一致。
4. **N42 共识与网络**。先做只读同步。验证 HotStuff-2 消息、BLS 证书、锁和最终性。投票前持久化水位。通过断电恢复、超时换主、乱序和重复消息测试后，使用临时密钥与四端组七节点测试网。五种客户端都要提案，逐高度核对最终块和状态根，落后重启后追平。
5. **Ethereum EL**。复用执行内核，单独实现 Ethereum 分叉表、MPT、区块导入、JSON-RPC 和 Engine API。按目标分叉跑 execution-spec-tests，与独立 CL 验证载荷构建、无效载荷拒绝和重组。
6. **Ethereum CL**。从 Beacon SSZ 和状态转换开始，接入 fork choice、同步、最终性和验证者保护。跑 consensus-spec-tests，与独立 EL 及本项目 EL 分别做多客户端开发网测试。N42 的 HotStuff、QMDB 和延迟字段只在 N42 路径启用。

## 性能与改动约束

先优化可重复测量的瓶颈。首个基线是固定区块集的单线程导入，随后测七节点持续出块。
固定硬件、编译参数、创世、交易集与状态快照，分开测转账、合约和热点冲突。预热后每组跑五次，记录中位有效 TPS、导入和最终性 p95/p99、峰值 RSS、磁盘写入量。
每次只改一个热点。优先减少复制、分配和重复计算。并行执行须与串行结果逐块一致。任何根差异、丢块或恢复失败均阻止合入。当前无 TPS 实测值。

## License

Licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.

External dependencies and test vectors retain their own licenses. Tests read the vectors from sibling repositories.
See [n42-ra test data](https://github.com/n42blockchain/n42-ra/blob/b1a8a2cc936167fcdeef7a660ca918a8b1fb3b21/testdata/README.md) and [N42-rs gov5 vectors](https://github.com/n42blockchain/N42-rs/blob/b94ac8de89053a770f710f728dd00b3ca14a4467/crates/n42/h2-consensus/testdata/profile1/gov5/README.md).
