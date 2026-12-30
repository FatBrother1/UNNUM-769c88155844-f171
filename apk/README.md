# ExprStr APK (multi-chain v4.1)

Pixel-style (KLDA) Android app with **5 selectable root chains** on HONOR Magic7 Pro PTP-AN70
(`6.6.118-android15-8-gf17133276a57-abogki518694926-4k`). Default / priority chain:
**CVE-2026-145930 DirtyWrap** (no Shizuku required).

| 链路 | 入口 | 说明 |
|---|---|---|
| **CVE-2026-145930 DirtyWrap**（默认/优先） | 普通 App，免 Shizuku | kTLS 页缓存写 → crash_dump64 桥 → dfroot.ko → rs root shell → ksud insmod(NOENFORCE)+late-load；短暂 Permissive 后恢复 Enforcing；实测 0.8s |
| expr_str · tracefs hist | Shizuku shell 域 | 直方图 expr_str 溢出写 cred/AVC → init_module 官方 332 manager.ko（全程 Enforcing，0.6s 实测） |
| CVE-2026-97935 · tracefs UAF | Shizuku shell 域 | tracefs hist named-trigger UAF + KREAD → cred/AVC → manager.ko + ksuhook + kc_tee_guard → ksud/launcher（全程 Enforcing，真机 636ms） |
| CVE-2026-99235 · 混合链 | Shizuku shell 域 | sched_blocked_reason 采 slide → ko_patch official331 → stage0/1/3b（ksud late-load）+ 同窗口 ksuhook/ksud install/features/launch |
| **UNNUM-769c · 合成事件 OOB** | Shizuku shell 域 | 合成事件 `long[]` 栈字段 32 位长度回绕 → 跨页越界写 PTE → 改写 LSM capable/capset 钩子 + permissive → `capset`/`setresuid(0)` → kopatch official332 manager.ko + ksuhook + ksud install/features/launch；干净 boot 实测 v4.0 成功段 596ms（含自动 re-exec 648ms）；v4.1 优化门控/oracle 后 live-boot 成功段 73–109ms，干净 boot 预计约 0.35–0.4s |

## UI

- 顶部主题 chip（跟随/日间/夜间）、hero 状态卡（随所选链路切换 kicker/副标题/安全边界提示）、
  温度/内存统计卡、双 picker（选择管理器 / 选择提权链路）、并排「一键提权 | 环境检查」、运行日志
  （清空/全屏/展开）、安全边界、提示、使用顺序、复制日志。
- 点「选择提权链路」弹出 5 条链路列表，DirtyWrap 标「优先链路」并默认选中。

## Chain details

- **DirtyWrap**: native `libdw_f171.so` + `librs.so`（NDK 编译，`dw/` 源码与针对本包
  `com.fatbrother1.exprstr` 打过 UMH 补丁的 `dfroot-android15-6.6.ko`），资产 `route_dw/ksu332_noforce.ko`
  与 `route/bundle/ksud`。拒绝在当前 boot 已有 `/system/bin/su` 时运行（提示重启）。
- **expr_str**: `route/expr_opt` + `route/bundle`（official332: manager.ko/syms/kopatch/meta/ksuhook/ksud），
  shell 脚本拷贝到 `/data/local/tmp/exprf171` 后 `expr_opt --enfroute`，su 校验后成功。
- **97935**: `route_97935/{cve97935,kc_tee_guard-f171.ko}` + 同一 official332 bundle；引擎自带
  ksuhook/tee guard/ksud install/features/launch，环境 `CVE97935_ENFORCING=1 CPU_A=6 CPU_B=2 KSU_PARAM=allow_shell=1`。
- **99235**: `route_99235/`（修改版 `cve99235`：在 verified harness 基础上增加同窗口
  `CVE99235_COMPANION` ksuhook 与 `CVE99235_KSUD` 落盘后的 `ksud install`/features/force-stop/launch；
  源码 `third_party/harness/`）。App 先由 shell 运行 `grab-slide.sh` 采集，再用 Java `SlideSolver`
  求 slide，然后 `ko_patch` + stage0/stage1/stage3b。成功判据为 stage0/1/3b PASS（与 hapt-99235 verified 一致），
  su 状态单独告警。
- **UNNUM-769c**: `route_unnum/fast769c_f171`（MPL-2.0，移植自 `AwesomeHyper/UNNUM-769c88155844`
  的 fast769c，见 `route_unnum/NOTICE.txt`）+ 同一 official332 bundle + `route_unnum/syms_min.txt`
  （242 个 manager.ko 所需符号，输出 KO 哈希与全量 syms 一致）。Shell 脚本拷贝到
  `/data/local/tmp/unnumf171` 后以 `UNNUM_BUNDLE` 运行；引擎自动推导 slide、改 LSM 钩子提权、
  kopatch + `init_module(allow_shell=1)` + ksuhook + ksud install/features + 拉起管理器，
  并完成钩子恢复/PTE 修复/tracefs 清理/`enforcing=1`。v4.1 优化：精简 syms、已安装跳过
  ksud install、单次 `feature load`、清理后再启动管理器、未运行跳过 force-stop、oracle 默认
  N=4096/B=256 + re-exec。成功判据为退出码 0、`SU_CHECK OK` 与 `RESULT fail_count=0`。

## Requirements / caveats

- 仅适配 f171 内核；**干净 boot**（本 boot 未加载过 KernelSU）。成功后仅当前 boot 生效，重启恢复。
- DirtyWrap 不需要 Shizuku；其余四条需要 Shizuku 运行并授权。仅限本人设备并已备份。
- 97935 引擎会尝试拉起已安装的 KernelSU 管理器（`me.weishu.kernelsu`）；本 APK 不内置管理器 APK。
- **真机验证状态**：DirtyWrap 0.8s、expr_str 0.6s 已在 f171 真机跑通；97935 与此前
  hapt-97935 v1.3.0 同引擎/资产（636ms 真机验证）；99235 的 stage0/1/3b 为之前已验证流程，
  新增的同窗口 ksuhook + userspace 收尾需在干净 boot 上实测确认；UNNUM-769c 已在干净 boot
  （boot `e4937b8a`）Shell 域实测 `init_module rc=0 live=1`、`ksuhook` Live、ksud/features/管理器
  启动并 `RESULT fail_count=0`（成功段 596ms，含自动 re-exec 约 648ms）。

## Build

Linux + Android SDK 36（platforms/android-36, build-tools/36.0.0）+ NDK + JDK 17+：

```sh
./build.sh    # javac/d8/aapt2 + NDK 编译 DirtyWrap native + zipalign + apksigner
# -> dist/ExprStr-f171-v4.1.apk
```

`libs/` 内置 Shizuku API/Provider/AIDL/Shared 13.1.5 与 androidx.annotation 1.3.0。
