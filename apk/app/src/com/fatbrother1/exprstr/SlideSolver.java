package com.fatbrother1.exprstr;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Java port of hapt-99235 SlideSolver (tools/slide_from_bins.py):
 * pair sched_blocked_reason text callers with raw trace_pipe_raw pointers to
 * recover the 2 MiB-aligned KASLR slide.
 */
public final class SlideSolver {
    private SlideSolver() {}

    private static final String[] ANCHOR_SYMS = {
            "folio_wait_bit_common", "worker_thread", "rcu_gp_fqs_loop",
            "kthread_flush_work", "rpm_resume", "icc_set_bw",
            "synchronize_rcu_expedited", "rcu_gp_kthread"
    };
    private static final long[] ANCHOR_ADDRS = {
            0xffffffc08009de44L, 0xffffffc0801856e8L, 0xffffffc0800289f4L,
            0xffffffc0802e0f38L, 0xffffffc0800f8ae8L, 0xffffffc080132b84L,
            0xffffffc0801703a4L, 0xffffffc0801733d8L
    };

    private static final Pattern CALLER = Pattern.compile(
            "caller=([A-Za-z0-9_.$]+)\\+0x([0-9a-fA-F]+)");
    private static final long TEXT_MIN = 0xffffffc000000000L;
    private static final long SLIDE_ALIGN = 0x200000L;
    private static final long SLIDE_MAX = 0x10000000000L;
    private static final long TEXT_LINK_BASE = 0xffffffc080000000L;
    private static final long TEXT_WINDOW = 0x3000000L;

    public static final class Result {
        public final Long slide;
        public final String detail;
        Result(Long slide, String detail) { this.slide = slide; this.detail = detail; }
    }

    private static final class AnchorKey {
        final String sym;
        final long off;
        AnchorKey(String sym, long off) { this.sym = sym; this.off = off; }
        @Override public boolean equals(Object o) {
            if (!(o instanceof AnchorKey)) return false;
            AnchorKey k = (AnchorKey) o;
            return off == k.off && sym.equals(k.sym);
        }
        @Override public int hashCode() { return sym.hashCode() * 31 + (int) (off ^ (off >>> 32)); }
    }

    private static long anchorBase(String sym) {
        for (int i = 0; i < ANCHOR_SYMS.length; i++) {
            if (ANCHOR_SYMS[i].equals(sym)) return ANCHOR_ADDRS[i];
        }
        return 0L;
    }

    private static byte[] readAll(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static String hex(long v) { return "0x" + Long.toHexString(v); }

    public static Result solve(File dir) {
        File sched = new File(dir, "bl_text_sched.txt");
        File textFile = (sched.exists() && sched.length() > 0)
                ? sched : new File(dir, "bl_text.txt");
        if (!textFile.exists() || textFile.length() == 0) {
            return new Result(null, "没有文本 trace（" + textFile + "）");
        }
        HashMap<AnchorKey, Integer> textCounts = new HashMap<>();
        try {
            String text = new String(readAll(textFile), StandardCharsets.UTF_8);
            String[] lines = text.split("\n", -1);
            for (String line : lines) {
                Matcher m = CALLER.matcher(line);
                while (m.find()) {
                    String sym = m.group(1);
                    if (anchorBase(sym) == 0L) continue;
                    long off = Long.parseUnsignedLong(m.group(2), 16);
                    AnchorKey k = new AnchorKey(sym, off);
                    Integer c = textCounts.get(k);
                    textCounts.put(k, c == null ? 1 : c + 1);
                }
            }
        } catch (Throwable t) {
            return new Result(null, "读取文本 trace 失败: " + t);
        }
        if (textCounts.isEmpty()) {
            return new Result(null, "文本 trace 里没有可识别的 caller 锚点");
        }

        HashMap<Long, Integer> rawCounts = new HashMap<>();
        File[] binFiles = dir.listFiles();
        int nbins = 0;
        if (binFiles != null) {
            for (File file : binFiles) {
                if (!file.isFile()) continue;
                if (!file.getName().startsWith("bl_") || !file.getName().endsWith(".bin")) continue;
                nbins++;
                try {
                    byte[] data = readAll(file);
                    if (data.length < 8) continue;
                    ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
                    for (int i = 0; i + 8 <= data.length; i += 4) {
                        long q = buf.getLong(i);
                        if (Long.compareUnsigned(q, TEXT_MIN) >= 0 && (q & 3L) == 0L) {
                            Integer c = rawCounts.get(q);
                            rawCounts.put(q, c == null ? 1 : c + 1);
                        }
                    }
                } catch (Throwable ignored) {}
            }
        }
        if (nbins == 0) return new Result(null, "没有 bl_*.bin 原始捕获");
        if (rawCounts.isEmpty()) return new Result(null, "原始捕获里没有内核文本指针");

        List<Map.Entry<Long, Integer>> rawTop = new ArrayList<>(rawCounts.entrySet());
        Collections.sort(rawTop, new Comparator<Map.Entry<Long, Integer>>() {
            @Override public int compare(Map.Entry<Long, Integer> a, Map.Entry<Long, Integer> b) {
                return b.getValue().compareTo(a.getValue());
            }
        });
        if (rawTop.size() > 64) rawTop = new ArrayList<>(rawTop.subList(0, 64));

        List<Map.Entry<AnchorKey, Integer>> textTop = new ArrayList<>(textCounts.entrySet());
        Collections.sort(textTop, new Comparator<Map.Entry<AnchorKey, Integer>>() {
            @Override public int compare(Map.Entry<AnchorKey, Integer> a, Map.Entry<AnchorKey, Integer> b) {
                return b.getValue().compareTo(a.getValue());
            }
        });
        if (textTop.size() > 64) textTop = new ArrayList<>(textTop.subList(0, 64));

        HashMap<Long, Integer> scores = new HashMap<>();
        for (Map.Entry<Long, Integer> re : rawTop) {
            long q = re.getKey();
            int cq = re.getValue();
            for (Map.Entry<AnchorKey, Integer> te : textTop) {
                AnchorKey key = te.getKey();
                long base = anchorBase(key.sym);
                if (base == 0L) continue;
                int ct = te.getValue();
                long link = base + key.off;
                if (Long.compareUnsigned(q, link) < 0) continue;
                long slide = q - link;
                if ((slide & (SLIDE_ALIGN - 1)) != 0L) continue;
                if (Long.compareUnsigned(slide, SLIDE_MAX) >= 0) continue;
                int weight = Math.min(cq, ct);
                Integer old = scores.get(slide);
                scores.put(slide, old == null ? weight : old + weight);
            }
        }
        if (scores.isEmpty()) return new Result(null, "没有 2 MiB 对齐的候选 slide");
        long bestSlide = 0L;
        int bestVal = 0;
        boolean have = false;
        for (Map.Entry<Long, Integer> e : scores.entrySet()) {
            if (!have || e.getValue() > bestVal) {
                have = true;
                bestSlide = e.getKey();
                bestVal = e.getValue();
            }
        }
        if (!have || bestVal <= 0) return new Result(null, "候选得分为 0，拒绝使用");

        ArrayList<String> pairText = new ArrayList<>();
        for (Map.Entry<Long, Integer> re : rawTop) {
            long q = re.getKey();
            int cq = re.getValue();
            for (Map.Entry<AnchorKey, Integer> te : textTop) {
                AnchorKey key = te.getKey();
                long base = anchorBase(key.sym);
                if (base == 0L) continue;
                int ct = te.getValue();
                long link = base + key.off;
                if (Long.compareUnsigned(q, link) < 0) continue;
                if (q - link != bestSlide) continue;
                int weight = Math.min(cq, ct);
                pairText.add("  raw=" + hex(q) + " (n=" + cq + ") <- " + key.sym
                        + "+" + hex(key.off) + " (n=" + ct + ") w=" + weight);
            }
        }
        Collections.sort(pairText, Collections.reverseOrder());
        StringBuilder info = new StringBuilder();
        for (int i = 0; i < pairText.size() && i < 4; i++) {
            if (i > 0) info.append('\n');
            info.append(pairText.get(i));
        }

        int support = 0;
        long bestBase = bestSlide + TEXT_LINK_BASE;
        for (Long q : rawCounts.keySet()) {
            if (Long.compareUnsigned(q, bestBase) >= 0
                    && Long.compareUnsigned(q - bestBase, TEXT_WINDOW) < 0) {
                support++;
            }
        }
        StringBuilder detail = new StringBuilder();
        detail.append("slide=").append(hex(bestSlide))
                .append(" score=").append(bestVal)
                .append(" anchors=").append(pairText.size())
                .append(" support=").append(support);
        if (info.length() > 0) detail.append('\n').append(info);
        return new Result(bestSlide, detail.toString());
    }
}
