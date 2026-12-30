# UNNUM-769c88155844 — f171 适配（HONOR Magic7 Pro / 6.6.118）

将 [AwesomeHyper/UNNUM-769c88155844](https://github.com/AwesomeHyper/UNNUM-769c88155844) 的
`tools/fast769c.c`（合成事件 `long[]` 栈字段 32 位长度回绕 → 跨页越界写 → PTE 页劫持 →
SELinux permissive/root → KernelSU）移植到 **HONOR Magic7 Pro PTP-AN70** /
`6.6.118-android15-8-gf17133276a57-abogki518694926-4k`，并集成进多链路像素风 App **ExprStr v4.1**。

English summary: clean-room port of the UNNUM-769c synthetic-event stack-field 32-bit length-wrap
OOB write chain to HONOR PTP-AN70 f171 (kernel 6.6.118, 4 KiB pages). Shell-domain (uid 2000,
`u:r:shell:s0`, SELinux Enforcing) full chain loading KernelSU 3.3.2 via ko_patch + init_module
verified on a clean boot in ~0.65 s (v4.0: 596 ms successful segment; 648 ms including one automatic
re-exec). v4.1 optimizes the gate/oracle: measured 73–109 ms successful segment on a live boot
(KernelSU EEXIST path); clean-boot estimate ~0.35–0.4 s pending reboot re-measurement.

> **真机实测通过（2026-12-30，干净 boot `e4937b8a-56f9-414e-8847-9d7c54adb62a`）**：
> Shizuku Shell 域（`u:r:shell:s0`，uid 2000，Enforcing，无 root）运行完整链路 —
> `slide=0x1dbfa00000`、`kopatch` 387,983 B（`PATCHED=242 MISSING=0 FALLBACK=0`）、
> **`init_module(manager_patched.ko, "allow_shell=1") rc=0 live=1`**（~266 ms）、
> `ksuhook init_module rc=0 live=1`、ksud 3.3.2 落盘/features/管理器启动、
> 恢复钩子/修复 PTE/清理/`enforcing=1`，**`RESULT fail_count=0`**。
> 重跑成功段 **596 ms**（含首次 12 次重试 miss + 自动 re-exec 的整次调用约 648 ms）。
> 加载后 `/system/bin/su -c id` → `uid=0(root) u:r:ksu:s0`、Enforcing、`CapEff=0x1ffffffffff`；
> `/proc/modules` 中 `kernelsu`/`ksuhook` Live；管理器 `me.weishu.kernelsu` 持有 `[ksu_driver]` fd。
> 日志见 `port/evidence/cleanboot_full.log`、`cleanboot_oracle.log`、`cleanboot_postroot.txt`。
> 另在已有 root 的 boot 上完成 `NOLOAD=1` 20/20 连续成功（31–55 ms，全部 `attempt=0`）。
>
> **v4.1 优化（2026-12-30）**：kopatch 改用精简 `syms_min.txt`（242 符号，输出 KO 哈希与全量
> syms 完全一致，~21 ms → 3–6 ms）；目标同大小时跳过 5.4 MB ksud 复制；已安装时跳过
> `ksud install`；写入 `.feature_config` 后用单次 `ksud feature load` 代替 4 次 `feature set`；
> 管理器未运行时跳过 `force-stop`，去掉 `resolve-activity` 并按固定组件启动；管理器启动移到
> tracefs 清理之后，避免 App 启动负载拖慢 `synchronize_rcu_tasks_trace`；oracle 默认
> `SPRAY_N=4096, SPRAY_B=256`（live 采样 20/20 首轮 attempt0 命中）。当前 live boot
> （KernelSU 已加载、EEXIST 分支）完整链路成功段 **73–109 ms**（`port/evidence/opt_live_1..3.log`）；
> `init_module` 自身的 266 ms 为模块初始化固定开销，干净 boot 成功段估算约 **0.35–0.4 s**
> （需重启后实测确认）。

仅适配上述 f171 内核，设备须为本人所有并已备份。

## 目录

| 路径 | 内容 |
|---|---|
| `port/src/fast769c_f171.c` | f171 适配的主链源码（利用 + 提权 + KernelSU 门控 + 修复/清理） |
| `port/src/calib_f171.c` | 安全校准：6.6 `trace_marker` 截断/事件尺寸、synth/hist 解析器、uhid kmalloc 泄漏（req=9264/alloc=16384） |
| `port/src/pm_f171.c` | `/proc/self/pagemap` 零页 PFN 校验工具（验证 `PA_BASE`） |
| `port/src/drop_uid.c` | 真机测试辅助：root 降权到 uid 2000 且清空 capabilities，保留 uhid/readtracefs 组 |
| `port/out/` | 预编译 aarch64 二进制：`fast769c_f171`（43,440 B，sha256 `69db7e8b…`）等 |
| `port/bundle/` | KernelSU v3.3.2 official332 bundle（`manager.ko` `ksud` `ksuhook.ko` `kopatch` `syms.txt` `syms_min.txt` `meta`） |
| `port/scripts/run_shell.sh` | Shell 域一键运行脚本（复制到 `/data/local/tmp/unnumf171` 并运行） |
| `port/Makefile` | 设备上 `make` 构建全部二进制（自动 `patchelf --remove-rpath`） |
| `port/README.zh-CN.md` | 详细适配文档、常量复核、验证证据与限制 |
| `port/evidence/` | 真机日志（`cleanboot_*`、`final_batch/`、`gate_init_only.log`、`reexec_test.log` 等） |
| `apk/` | 集成本链路的 **ExprStr v4.1** 源码（5 条可选链路，PixelUI 像素风界面，无 Gradle 构建） |

## 快速开始

### 方式 A：APK（ExprStr v4.1，推荐）

1. 下载 Release 中的 `ExprStr-f171-v4.1.apk`（9,841,662 B，sha256
   `5830625c73b22d0572af3f0c8b58ad6db51a5e79a4dc21b8892c1528aabc4048`，
   `com.fatbrother1.exprstr`，versionCode 7 / versionName 4.1）。
2. 先**重启手机**（保证干净 boot，当前 boot 未加载过 KernelSU），启动 **Shizuku** 服务并授权。
3. 打开 App →「选择提权链路」→ 选 **UNNUM-769c · 合成事件 OOB** →「一键提权」。
4. 成功后弹窗显示路线与耗时，可点「打开管理器」；验证：
   `/system/bin/su -c 'id; cat /sys/fs/selinux/enforce'` → `uid=0(root)` 与 `1`。
5. 当前 boot 已加载过 KernelSU 时脚本会以退出码 9 停止并提示重启；重启即恢复原状。

ExprStr v4.1 共 5 条可选链路：DirtyWrap（CVE-2026-145930，免 Shizuku）、expr_str、
CVE-2026-97935、CVE-2026-99235、UNNUM-769c。本仓库 `apk/` 为完整 v4.1 工程，38 上
`./build.sh` 可重建（需 Android SDK 36 + NDK + JDK 17+）。

### 方式 B：独立 Shell 脚本（无 APK）

要求 Shell 域进程：uid 2000，组含 `uhid`(3011) 与 `readtracefs`(3012)，SELinux Enforcing、无 root
（adb shell / Shizuku shell / `rish`）。把 `port/` 放到可读目录后运行：

```sh
sh port/scripts/run_shell.sh
```

脚本会复制二进制与 bundle 到 `/data/local/tmp/unnumf171/`、恢复可执行位并运行，清理也在链内完成。
环境变量：

| 变量 | 作用 |
|---|---|
| `NOLOAD=1` | 跳过 KernelSU 门控，只验证利用/提权/修复/清理 |
| `GATE_INIT_ONLY=1` | 只跑 kopatch + `init_module` 后停止（可安全用于已 root 的 live boot） |
| `ORACLE_ONLY=1` | 只验证到 oracle/轮转（几何检查） |
| `UNNUM_BUNDLE=DIR` | 覆盖 bundle 目录（APK 脚本会设置） |
| `ORACLE_DEBUG=1` | 打印每次 oracle 探测的原始字节 |

成功判据：退出码 0、`RESULT fail_count=0`（APK 路径还要求 `SU_CHECK OK`）。

## 漏洞与 f171 适配要点

- **根因**：合成事件 `long[]` 栈字段首 qword 低 32 位满足 `(u32)(v+1)*8 ≡ 0 (mod 2^32)` 时预留长度
  回绕为 0；`trace_stack()` 随后无边界检查地 `memcpy` 最多 128 B，越过 28 B 事件末尾写相邻物理页。
- **几何**：单事件 `ev long[] st; char[] s` 兼作 oracle 与写。oracle `T=4044`（`s` 打印物理邻页
  offset 0）；命中后再完成一次探测轮转，被验证页位于 ring 链表 index 1；写 `T=4048` 使 128 B 拷贝
  落在 ring 4076 = 4 B 页尾 + 邻页 0..123 = `PTE[0..14]` + `PTE[15]` 低 32 位。
- **6.6 差异**：`trace_marker` 单次写上限 `TRACE_BUF_SIZE=1024`，每段填充拆 4 次写并同步修改统计
  事件计数（`PAD_*_EV=4`）；本机分配器状态下 oracle 命中在 **CPU6**（`TCPU=6`），重试上限 12，
  miss 时自动 `execv("/proc/self/exe")` re-exec（最多 3 次）。
- **物理常量（本内核/本设备）**：`PA_BASE=0xa8000000`（跨两次重启实测稳定；通过
  `/proc/self/pagemap` 读缺页零页 PFN `0xaa370` → 物理 `0xaa370000` 反推）；钩子页
  `_text+0x1699000`；`selinux_state` 页 `_text+0x23ba000`（`enforcing@0x418`）；零页
  `_text+0x2370000`。KASLR slide 运行时由钩子表指针推导（两次 boot 实测 `0x286e800000`、
  `0x1dbfa00000`）。
- **提权（6.6 无 static_call keys）**：读取 `capability_hooks` entry0/5（页 +0xe0/+0x1a8 =
  `cap_capable`/`cap_capset`）与 `selinux_hooks` entry7/8（+0xc28/+0xc50 =
  `selinux_capset`/`selinux_capable`），校验均属同一 slide 后改写为 `bpf_lsm_capable`/
  `bpf_lsm_capset`（反汇编均返回 0，KCFI 类型哈希一致），并置 `selinux_state.enforcing=0`；
  `capset(full)` + `setresuid(0)` 得 `uid=0`（`CapEff` 仍为 0，因此门控期间保持钩子改写与
  permissive，直到 kopatch/init_module/ksuhook/ksud 完成后再恢复）。
- **写轮载荷**：`V[0]=selinux_state 页|PTE_FLAGS_N`、`V[1]=钩子页|PTE_FLAGS_N`、
  `V[2..14]=零页 PTE`、`V[15]=0`；跨 CPU 扫描 `region+0x418` 找 `0x00000101` 信号。
  `PTE_FLAGS_N=0x00e8000000000f43`（`pte_mkdirty(pte_mkwrite())` 可写用户 PTE），
  `PTE_ZERO_FLAGS=0x0160000000000fc3`（`_PAGE_READONLY | PTE_SPECIAL`）。
- **KernelSU 门控**：`kopatch manager.ko out.ko syms.txt <slide> <release> --no-honor-abi
  --no-verify --no-track --flavor kernelsu` → `init_module(patched, "allow_shell=1")`
  （接受 rc=0 或 EEXIST）→ `ksuhook.ko` → `/data/adb/ksud` 0755 + `u:object_r:ksu_file:s0` +
  `ksu/bin/{ksud,su}` 符号链接 → `ksud install` → `ksud feature set su_compat 1 / kernel_umount 1 /
  selinux_hide 0 / adb_root 0` → 拉起 `me.weishu.kernelsu`。
- **修复与清理**：同一验证页做修复轮把 `PTE[0..14]` 恢复为零页 PTE，`mprotect` 回读为 0；
  移除 hist/触发器/合成事件、恢复 `buffer_size_kb`、reset trace、truncate `error_log`，写回
  `enforcing=1`；失败或权限受限时通过 `disable_event` dance 清理（已在 uid 2000 Shell 域验证）。

更完整的常量复核、验证记录与环境要求见 `port/README.zh-CN.md`。

## 真机验证摘要

| 测试 | 结果 |
|---|---|
| 干净 boot `e4937b8a`，Shell 域 `ORACLE_ONLY=1` | PASS（自动 re-exec 2 次后命中；清理干净） |
| 干净 boot 完整链路（Shizuku Shell） | PASS：`init_module rc=0 live=1`、`ksuhook rc=0 live=1`、ksud 3.3.2 / features / 管理器 / `fail_count=0`；成功段 596 ms，含首次 miss+清理 648 ms |
| 加载后状态 | `su` → `uid=0(root) u:r:ksu:s0` Enforcing `CapEff=0x1ffffffffff`；`kernelsu`/`ksuhook` Live；管理器 PID 16934 持 `[ksu_driver]` fd；`error_log=0`、dmesg 无 Bad page/oops/BUG/panic |
| 已有 root boot，`NOLOAD=1` | 20/20 成功（`attempt=0`，31–55 ms）；强制 miss re-exec 测试 PASS |
| `GATE_INIT_ONLY=1`（live root） | PASS：kopatch 387,983 B `PATCHED=242 MISSING=0`，`init_module` EEXIST 分支被正确接受 |
| 收尾 | `enforce=1`、`tracing_on=0`、`buffer_size_kb=1410`、trigger/synthetic 仅厂商项、无残留进程 |
| **v4.1 优化后 live boot**（EEXIST 分支，管理器已停止） | PASS 3/3：成功段 73–109 ms（oracle 20–30 ms、kopatch 3.4–5.7 ms、feature load/stage 6–13 ms、cleanup 7–17 ms、启动管理器 20–30 ms）；`port/evidence/opt_live_1..3.log` |
| v4.1 干净 boot 复测 | 待重启确认（`init_module` 266 ms 固定开销，按分段估算成功段约 0.35–0.4 s） |

## 构建

- 独立链：在设备上用 clang（`make`，生成 `port/out/*`）或任意 aarch64 Android 工具链交叉编译。
- APK：在 Linux（Android SDK 36 + NDK + JDK 17+）执行 `cd apk && ./build.sh` → `dist/ExprStr-f171-v4.1.apk`。

## 限制与声明

- 常量与钩子表偏移仅针对本仓库验证的 f171 内核镜像；换内核/OTA 需重新推导。
- 需要干净 boot（当前 boot 未加载 KernelSU）；成功后仅当前 boot 生效，重启恢复。
- oracle 邻页命中依赖分配器状态，为概率性；内建重试 + 自动 re-exec 兜底。
- 仅用于本人已备份设备的授权安全研究；请遵守当地法律与设备保修条款。

## 许可与致谢

- 上游研究与 `fast769c.c`：`AwesomeHyper/UNNUM-769c88155844`（MPL-2.0，Copyright (c) 2026 Aoki-Shinshi）。
- 本仓库 f171 移植、ExprStr 集成与验证：MPL-2.0；详见 `LICENSE`、`LICENSES/`、`NOTICE`。
- KernelSU official332 bundle 资产：GPL-2.0；ExprStr APK 其余第三方组件见 `apk/NOTICE`。
