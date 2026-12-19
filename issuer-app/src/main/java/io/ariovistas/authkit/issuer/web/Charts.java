package io.ariovistas.authkit.issuer.web;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;

/** A small server-rendered SVG bar chart for the console (no JavaScript, works under a strict CSP). */
final class Charts {

    private static final DateTimeFormatter HOUR = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneOffset.UTC);

    private Charts() {
    }

    /** Stacked bars per hour: SUCCESS in teal, DENIED in amber, anything else in grey. */
    static String eventsByHour(Map<Instant, Map<String, Long>> buckets) {
        int width = 720;
        int height = 180;
        int left = 34;
        int bottom = 24;
        int n = Math.max(1, buckets.size());
        long max = buckets.values().stream()
                .mapToLong(m -> m.values().stream().mapToLong(Long::longValue).sum()).max().orElse(0);
        long top = Math.max(4, niceCeil(max));
        double slot = (width - left - 8) / (double) n;
        double bar = Math.max(2, slot * 0.7);
        double plot = height - bottom - 10;
        StringBuilder svg = new StringBuilder();
        svg.append("<svg class=\"chart\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ").append(width)
                .append(' ').append(height).append("\" role=\"img\" aria-label=\"Security events per hour\">");
        for (int i = 0; i <= 4; i++) {
            double y = 10 + plot - plot * i / 4.0;
            svg.append(String.format("<line x1=\"%d\" x2=\"%d\" y1=\"%.1f\" y2=\"%.1f\" class=\"grid\"/>",
                    left, width - 4, y, y));
            svg.append(String.format("<text x=\"%d\" y=\"%.1f\" class=\"axis\" text-anchor=\"end\">%d</text>",
                    left - 6, y + 4, top * i / 4));
        }
        int i = 0;
        for (Map.Entry<Instant, Map<String, Long>> e : buckets.entrySet()) {
            double x = left + slot * i + (slot - bar) / 2;
            double y = 10 + plot;
            long ok = e.getValue().getOrDefault("SUCCESS", 0L);
            long denied = e.getValue().getOrDefault("DENIED", 0L);
            long other = e.getValue().values().stream().mapToLong(Long::longValue).sum() - ok - denied;
            for (Object[] part : new Object[][] {{ok, "ok"}, {denied, "denied"}, {other, "other"}}) {
                long v = (Long) part[0];
                if (v <= 0) {
                    continue;
                }
                double h = plot * v / top;
                y -= h;
                svg.append(String.format("<rect x=\"%.1f\" y=\"%.1f\" width=\"%.1f\" height=\"%.1f\" class=\"%s\"><title>%s %s: %d</title></rect>",
                        x, y, bar, h, part[1], HOUR.format(e.getKey()), part[1], v));
            }
            if (i % 4 == 0) {
                svg.append(String.format("<text x=\"%.1f\" y=\"%d\" class=\"axis\" text-anchor=\"middle\">%s</text>",
                        x + bar / 2, height - 6, HOUR.format(e.getKey())));
            }
            i++;
        }
        svg.append("</svg>");
        return svg.toString();
    }

    static long niceCeil(long value) {
        if (value <= 4) {
            return 4;
        }
        long magnitude = (long) Math.pow(10, Math.floor(Math.log10(value)));
        for (long step : new long[] {1, 2, 4, 5, 6, 8, 10}) {
            long candidate = step * magnitude;
            if (candidate >= value && candidate % 4 == 0) {
                return candidate;
            }
        }
        return ((value + 3) / 4) * 4;
    }
}
