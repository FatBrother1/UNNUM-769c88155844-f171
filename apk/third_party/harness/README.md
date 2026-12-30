# cve99235 harness (modified for multi-chain APK)

Based on `ptp-f171/harness` (itself derived from `cve-2026-99235-f171-pub`, MPL-2.0).
Compared with upstream/verified 99235 harness this build keeps the existing
`CVE99235_COMPANION` (ksuhook.ko in the same window) and `CVE99235_KSUD`
(ksud staged to /data/adb/ksud + chcon + symlinks) hooks, and adds a userspace
stage before restoring creds/SELinux: `ksud install`, `feature set su_compat 1 /
kernel_umount 1 / selinux_hide 0 / adb_root 0`, force-stop and launch of the
manager package (`me.weishu.kernelsu` / bundle PKG). Disable with
`CVE99235_KSU_STAGE=0`.
