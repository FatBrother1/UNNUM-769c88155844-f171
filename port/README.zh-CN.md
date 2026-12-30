# UNNUM-769c88155844 — f171 适配（HONOR Magic7 Pro / 6.6.118）

适配自 `AwesomeHyper/UNNUM-769c88155844` 的 `tools/fast769c.c`（原目标 OnePlus PYB110，Android 17，6.18.21）。
本工程把整条链移植到 HONOR PTP-AN70（Magic7 Pro，Android 16，内核
`6.6.118-android15-8-gf17133276a57-abogki518694926-4k`，4 KiB 页，VA_BITS=39，
SELinux Enforcing，Shell uid 2000 无 root）。

## 状态（2026-12-30，最新干净 boot `e4937b8a-56f9-414e-8847-9d7c54adb62a`）

| 项 | 结果 |
|---|---|
| uid 2000 零能力（CapEff=0）+ Enforcing，`NOLOAD=1` 全链（boot `6b418e41`，已有 root 环境） | **PASS**：最终构建 20/20 成功（全部 `attempt=0`，总耗时约 **31–55 ms**）；此前 8/8 + 3/3 成功；强制 CPU0 连续 miss 的 re-exec 测试通过（初次 miss 清理后自动重跑命中，`fail_count=0`） |
| 覆盖步骤 | uhid kmalloc 泄漏 → 合成事件/hist → 缩环 + 8 线程 PTE 喷射（2048×8；优化后默认 4096×8）→ grow/spray_b → oracle 命中与轮转 → T=4048 跨页写（`write_round_exact`）→ 扫描 `selinux_state`（`w=0x1010101`）→ 四个 LSM 钩子槽校验（boot 1 `slide=0x286e800000`，干净 boot `slide=0x1dbfa00000`，均运行时推导）→ 改钩子 + `enforcing=0` + `capset` + `setresuid(0)`（`uid=0`，`CapEff=0`）→ 恢复钩子 → 修复轮 + `mprotect` 回读为 0 → tracefs 清理 → `enforcing=1` |
| 门控前半段 `GATE_INIT_ONLY=1`（live-root boot） | **PASS**：`kopatch` exit=0，输出 387983 B（`PATCHED=242 MISSING=0 FALLBACK=0`）；`init_module(manager_patched.ko, "allow_shell=1")` 返回 `rc=-1 errno=17 (EEXIST)` 且 `live=1`，被正确接受；随后恢复/修复/清理全部 `fail_count=0` |
| **干净 boot 完整链路**（`u:r:shell:s0` uid 2000 Enforcing 无 root，Shizuku Shell） | **PASS**：`ORACLE_ONLY` 先通过（自动 re-exec 2 次后命中，清理干净）；随后完整链路第一次内部 12 次重试 miss → 自动 re-exec 1/3 → 命中（`probe=2 attempt=5`）→ 写轮/扫描/钩子校验（`slide=0x1dbfa00000`）→ `kopatch exit=0` 387983 B `PATCHED=242 MISSING=0` → **`init_module rc=0 errno=0 live=1`（316.8 ms，真正加载 kernelsu）** → **`ksuhook init_module rc=0 live=1`** → `stage ksud label_rc=0` → `ksud install`/features/启动管理器 → 恢复钩子/修复/清理/`enforcing=1`，`RESULT fail_count=0`（重跑成功段 596 ms；含首次 miss+清理约 648 ms） |
| 干净 boot 加载后校验 | `/system/bin/su -c id` → `uid=0(root) u:r:ksu:s0`、Enforcing、`CapEff=0x1ffffffffff`；`/proc/modules` `kernelsu`/`ksuhook` Live；`/data/adb/ksud` `ksud 3.3.2 (uapi: 7)`、`u:object_r:ksu_file:s0`、`ksu/bin/{su,ksud}` 符号链接；features `su_compat=1 kernel_umount=1 selinux_hide=0 adb_root=0`；管理器 `me.weishu.kernelsu` 运行（PID 16934，持有 `[ksu_driver]` fd）；`tracing error_log=0`、dmesg 无 Bad page/oops/BUG/panic |
| 收尾设备状态 | `enforce=1`、`tracing_on=0`、`buffer_size_kb=1410`、`rss_stat/trigger` 仅标题、`synthetic_events` 仅厂商项、无残留 keeper 进程、`/data/local/tmp/unnumf171` 已清理 |
| **门控/oracle 优化后（2026-12-30）** | live boot（已有 KernelSU，`init_module` EEXIST 分支、管理器已停止）连续 3 次成功：成功段 **73–109 ms**（oracle 20–30 ms、kopatch 3.4–5.7 ms、feature load/stage ~6–13 ms、cleanup 7–17 ms、启动管理器 ~20–30 ms）。干净 boot 的 `init_module` 266 ms 为模块本身开销；按分段估算优化后干净 boot 成功段约 **0.35–0.4 s**（需重启后实测确认）。 |

## f171 适配差异（相对原版 fast769c）

1. **6.6 trace_marker 单次写上限 1024 B**（`TRACE_BUF_SIZE`）：原版一次 `write(cnt=T-26)`
   在 6.6 会被截到 1024 B。现在 `pad_big(T)` 拆成多次写：每 1052 B 事件写一次 `cnt=1024`，
   余量按 `rem-26`（124–1052）或 `rem-22`（24–116）收尾。统计计数值同步改为
   `PAD_PAGE_EV=4`、`PAD_ORACLE_EV=4`、`PAD_WRITE_EV=4`（总字节数不变）。
2. **TCPU=6**：在当前 f171 分配器状态下，CPU6 能稳定命中（CPU0–5/7 的 ORACLE_ONLY 扫描均未命中，
   见 `evidence/cpu_sweep/`）；oracle 重试上限从 6 提到 12，重试时在 shrink 与 grow 之间额外
   做一次 `spray_one_cpu` 消耗释放的环页；12 次重试仍偶发 miss（约 1/15），因此加入进程内
   **自动 re-exec**（最多 3 次）：miss 时先完整清理 tracefs/释放 keeper，再 `execv("/proc/self/exe")`
   重来（`UNNUM_REEXEC` 计数）；最终版本 20/20 一次成功。后续参数扫描把默认值调为
   **SPRAY_N=4096、SPRAY_B=256**（20/20 首轮 attempt0 命中，见 `evidence/opt_live_*.log`），并支持
   环境变量覆盖：`UNNUM_TCPU`、`UNNUM_SPRAY_N`、`UNNUM_SPRAY_B`、`UNNUM_RETRIES`。
3. **物理常量（仅此内核/此 boot 有效）**：
   - `PA_BASE = 0xa8000000`（`_text` 物理基址）
   - 钩子页：link `_text + 0x1699000`（`capability_hooks` / `selinux_hooks`）
   - `selinux_state` 页：`_text + 0x23ba000`（`enforcing@0x418`，BTF `bool enforcing@0`）
   - `empty_zero_page`：`_text + 0x2370000`
   - 校验：root 读 `/proc/self/pagemap` 读缺页 PFN = `0xaa370` → 物理 `0xaa370000`，
     反推 `PA_BASE = 0xaa370000 - 0x2370000 = 0xa8000000`；oracle 签名
     `PTE_zero = 0x01600000aa370fc3` 低 32 位 `0xaa370fc3` 命中。
4. **4 KiB 页表标志复核**：`PTE_FLAGS_N = 0x00e8000000000f43`（`pte_mkdirty(pte_mkwrite())`
   后的可写用户 PTE：DBM/PXN/UXN/DIRTY/USER/SHARED/AF/NG）；`PTE_ZERO_FLAGS =
   0x0160000000000fc3`（`_PAGE_READONLY | PTE_SPECIAL`）。
5. **6.6 无 static_call capable/capset keys**：改用 **LSM 钩子表项函数指针改写**。
   vmlinux ELF 复核表项：
   - `capability_hooks`（页偏移 `0xc8` 起，每项 40 B）：entry0 hook `+0xe0` = `cap_capable`，
     entry5 hook `+0x1a8` = `cap_capset`
   - `selinux_hooks`（页偏移 `0xaf8` 起）：entry7 hook `+0xc28` = `selinux_capset`，
     entry8 hook `+0xc50` = `selinux_capable`
   - 四处改写为 `bpf_lsm_capable` / `bpf_lsm_capset`（反汇编均为 `mov w0,wzr; ret`，返回 0）；
     KCFI 类型哈希一致（capable `1895dc90`，capset `b9784dfd`）。
   - `selinux_state.enforcing` 置 0；`capset(full)` + `setresuid(0)` 后 `uid=0 euid=0`，
     但 `CapEff` 仍为 0（`bpf_lsm_capset` 只放行不写 cred）。因此门控期间必须保持钩子被改、
     `enforcing=0`，直到 kopatch/init_module/ksuhook/ksud 全部完成后再恢复。
6. **写轮载荷**：`V[0]=selinux_state 页`（信号扫描在 `region+0x418` 读 `0x00000101`）、
   `V[1]=LSM 钩子页`、`V[2..14]=PTE_zero`、`V[15]=0`；从喷射 CPU 的相邻 CPU 扫描避免 stale TLB。
7. **门控（KernelSU）**：运行 `bundle/kopatch manager.ko out.ko syms.txt <slide> <release>
   --no-honor-abi --no-verify --no-track --flavor kernelsu`（slide 由钩子运行时推导，
   release 读 `/proc/sys/kernel/osrelease`）→ `init_module(patched, "allow_shell=1")`
   （接受 rc=0 或 EEXIST）→ 加载 `ksuhook.ko` → 落盘 `/data/adb/ksud` 0755 + `u:object_r:ksu_file:s0`
   + `ksu/bin/{ksud,su}` 符号链接 → fork `ksud install` → `ksud feature set su_compat 1 /
   kernel_umount 1 / selinux_hide 0 / adb_root 0` → force-stop + 启动
   `me.weishu.kernelsu`。与 `expr-str-f171` 的 `expr_opt.c` 已验证流程一致。
8. **清理修正**：移除了 `cleanup_tracefs()` 开头无条件写 `enforcing=0` 的逻辑（原版为门控后
   收尾设计）；现在 `ORACLE_ONLY` / `NOLOAD` 收尾不会把设备留成 permissive。
   作为 uid 2000 清理时，若 `!ev` 因 enable 文件不可写失败，会自动走 `disable_event` dance 回退
   （已在 uid 2000 运行日志中验证可清干净）。
9. **/proc/modules 缓冲**：`module_live()` 由 8 KB 扩大到 256 KB（f171 的 `/proc/modules` > 46 KB），
   且门控不再硬依赖 `/proc/modules` 可读（`init_module` rc=0/EEXIST 即通过）。

## 构建

设备上（Termux clang）直接：

```sh
make            # 生成 out/fast769c_f171 out/calib_f171 out/pm_f171 out/drop_uid
```

Makefile 默认 `CC=cc`，编译后若存在 `patchelf` 会移除 RUNPATH（避免依赖 Termux 路径）。

## 部署与运行

目标运行环境（与原版相同）：**Shell 域**，`uid=2000`，附加组含 `uhid`(3011) 与
`readtracefs`(3012)，SELinux Enforcing，无 root（adb shell / Shizuku shell 等）。
tracefs 相关文件为 0666/0222；`/dev/uhid` 为 `uhid:uhid 0660`；`per_cpu/*/stats` 与
`per_cpu/*/trace_pipe*` 为 `root:readtracefs 0440/0640`。

把整个工程（或 `out/` + `bundle/` + `scripts/`）放到可读目录后，以 Shell 身份执行：

```sh
sh scripts/run_shell.sh
```

脚本会自动把 `out/fast769c_f171` 和 `bundle/*` 复制到 `/data/local/tmp/unnumf171/`，
恢复可执行权限（/sdcard 上会丢 x 位），然后运行。

环境变量：

| 变量 | 作用 |
|---|---|
| `NOLOAD=1` | 跳过 KernelSU 门控，只验证利用/提权/修复/清理（需要 uid 2000 或 root 均可） |
| `GATE_INIT_ONLY=1` | 执行 kopatch + `init_module` 后停止（在已有 root 的 live boot 上安全验证） |
| `ORACLE_ONLY=1` | 验证到 oracle/轮转即停（几何检查） |
| `UNNUM_BUNDLE=DIR` | 指定 bundle 目录（默认 `/data/local/tmp/unnumf171/bundle`） |
| `ORACLE_DEBUG=1` | 打印每次 oracle 探测的 `s=` 原始字节 |
| `CLEANUP_TIMING=1` | 打印 tracefs 清理各步骤耗时（调试用） |
| `UNNUM_TCPU` / `UNNUM_SPRAY_N` / `UNNUM_SPRAY_B` / `UNNUM_RETRIES` | Oracle 参数覆盖（默认 6 / 4096 / 256 / 12） |

辅助工具：

- `out/calib_f171`（root）：trace_marker 1024 截断/事件尺寸校准、synth+hist 解析器验证、
  uhid kmalloc 泄漏（req=9264/alloc=16384）与 128B 写返回 EOPNOTSUPP 校准、清理。
- `out/pm_f171`（root）：`/proc/self/pagemap` 验证读缺页零页 PFN（本 boot 为 `0xaa370`）。
- `out/drop_uid UID GID EXTRA_GID CMD...`：测试辅助工具，从 root 降权到 uid 2000 且清空
  capabilities、保留 `uhid`+`readtracefs` 组（本次真机验证用；正常链不需要）。

## 验证证据（`evidence/`）

- `opt_live_1.log`–`opt_live_3.log`：优化后二进制在当前 live boot（KernelSU 已加载、管理器已停止）
  完整链路 3 次 `fail_count=0`，成功段 73–109 ms（含 `CLEANUP_TIMING=1` 细分）。
- `cleanboot_oracle.log`：干净 boot（`e4937b8a`）Shell 域 `ORACLE_ONLY=1` 运行；
  PA_BASE 跨重启保持 `0xa8000000`，自动 re-exec 2 次后命中，tracefs 清理干净。
- `cleanboot_full.log`：干净 boot Shell 域完整链路；首次 miss 自动 re-exec 1 次后命中，
  `init_module(manager)`/`ksuhook` rc=0、ksud 落盘/features/管理器、修复清理全部 PASS，
  `RESULT fail_count=0`。
- `cleanboot_postroot.txt`：加载后 root/模块/ksud 版本与标签/features/管理器 PID 与
  `[ksu_driver]` fd/dmesg/tainted/error_log 检查记录。
- `final_batch/batch_1.log`–`batch_20.log`：上一 boot 上最终构建（含 re-exec）uid 2000 `NOLOAD=1`
  连续 20 次 `fail_count=0`（全部 `attempt=0`，31–55 ms，未触发 re-exec）。
- `reexec_test.log`：`-DTCPU=0` 强制 miss 测试；首次 miss 完整清理后自动 re-exec，
  第二轮命中并以 `fail_count=0` 结束。
- `final_1.log`–`final_3.log`：上一构建（12 次重试、无 re-exec）uid 2000 `NOLOAD=1`
  连续 3 次 `fail_count=0`。
- `noload_r1.log`–`noload_r8.log`：12 次重试版本 uid 2000 `NOLOAD=1` 连续 8 次成功
  （全部 `oracle HIT probe=0 attempt=0`，总耗时 33–50 ms）。
- `noload_r9_rpath.log`：移除 RUNPATH 后复测成功。
- `gate_init_only.log`：`GATE_INIT_ONLY=1` 门控前半段验证（kopatch 387983 B /
  `PATCHED=242 MISSING=0`，`init_module EEXIST live=1`，后续恢复/修复/清理 PASS）。
- `kopatch_test.log`：uid 2000 离线运行 kopatch 的输出。
- `cpu_sweep/cpu0..7.log`、`oracle_cpu6/c6_run1..6.log`：CPU 扫描与 CPU6 命中率记录
  （CPU6 初测 4/6，最终 12 次重试版本下 8/8 attempt0 命中）。
- `device_state.txt`：boot_id、uname、enforce=1、kptr_restrict=2。

## 产物哈希（当前构建）

```
69db7e8b2c06bfd92f9e48d8c697eedc2bee78920257665cf3e97e057528ed56  out/fast769c_f171
8d3c8379c3a840605a7a0a482b8bc0c243a630e010f2184684aea45394d6b530  out/calib_f171
e302c3780b97a4f2b7b40091b08a10334a0b68340d074696daef59ac7b8b070b  out/pm_f171
60358342f3478c443ec7655af6f8624d60f58916ff0b0926c517a6fef67c5026  out/drop_uid
9a104e400b53f5767ffc360ccc8604b2a34d5316e1257384543e634316291f5e  bundle/kopatch
010f6310a731e0495aed9c2bf53b12b3d3d3e3f16f69b859847a0008637cd9aa  bundle/syms_min.txt (242 entries)
```

bundle 哈希：

```
37f33047c4574ecf376757897a1abc043bc1525344c259b5b865d37c7e2accb3  bundle/manager.ko (387560 B)
08f891d2a58e530458d9ee0554734a351449a9b9b5929fe30287fc728b133bc4  bundle/ksud (5427408 B)
39ebf1a9ef1adbe16d74f04068095aeac73553d4cb9792b6da1dcad8e57da4b8  bundle/ksuhook.ko (205548 B)
9a104e400b53f5767ffc360ccc8604b2a34d5316e1257384543e634316291f5e  bundle/kopatch (585752 B)
f9ba11b405f9d1ebafa1058394b533191274d4715fe65b2a63ccf3ed0450320c  bundle/syms.txt (1578656 B)
9e61fd6bcb98e87dd61daf90147cef732a066fe673d4f4f058faf1505ee83262  bundle/meta (994 B)
```

## 文件

- `src/fast769c_f171.c`：主链（利用 + 提权 + 门控 + 修复/清理）。
- `src/calib_f171.c`、`src/pm_f171.c`、`src/drop_uid.c`：校准/验证/降权测试工具。
- `bundle/`：official332 KernelSU 门控资产（manager.ko/ksud/ksuhook.ko/kopatch/syms.txt/syms_min.txt/meta）。
- `Makefile`、`scripts/run_shell.sh`、`evidence/`。
- `LICENSE`、`LICENSES/`、`NOTICE`：沿用原仓库许可与声明。

## 限制与注意

- 物理基址 `PA_BASE` 与各页偏移是此内核镜像的常量（跨重启实测 `PA_BASE` 保持 `0xa8000000`）；
  KASLR slide 在运行时由钩子表指针推导，两次 boot 分别为 `0x286e800000` 和 `0x1dbfa00000`
  （均在链内正确算出并完成 kopatch）。换内核/OTA 需重新推导常量。
- 干净 boot 完整链路已在本机实测通过（见 `cleanboot_full.log`）；同一 boot 再次运行会走
  `init_module` EEXIST 分支（门控资产与流程与前面 `GATE_INIT_ONLY` 验证一致）。
- oracle 邻页命中依赖分配器状态，为概率性；内部最多 12 次重试（约每次 5 ms），miss 时先清理
  tracefs 再自动 re-exec（最多 3 次），仍失败才以退出码 5 返回。实测干净 boot 首次运行
  12 次重试 miss，re-exec 后命中，说明 re-exec 兜底确实生效。扫描失败但已发生 OOB 时会
  `pause_retain` 挂起不退出（沿用原版防崩溃设计）。
- 若在非 Shell 域（如 App `untrusted_app`）运行，`/dev/uhid` 与 tracefs 权限不可达，需要
  Shizuku Shell 或等价的 uid 2000 + uhid/readtracefs 组环境。
