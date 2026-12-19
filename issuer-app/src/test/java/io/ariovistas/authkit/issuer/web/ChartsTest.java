package io.ariovistas.authkit.issuer.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

class ChartsTest {

    @ParameterizedTest
    @CsvSource({"0,4", "3,4", "4,4", "5,8", "9,12", "30,40", "41,60", "70,80", "100,100", "101,200", "999,1000"})
    void axisTopsAreRoundAndDivideIntoFourTicks(long value, long expected) {
        assertThat(Charts.niceCeil(value)).isEqualTo(expected).isGreaterThanOrEqualTo(value);
        assertThat(Charts.niceCeil(value) % 4).isZero();
    }

    @Test
    void barsAreStackedPerOutcomeWithATooltip() {
        Map<Instant, Map<String, Long>> buckets = new LinkedHashMap<>();
        buckets.put(Instant.parse("2026-01-01T10:00:00Z"), Map.of("SUCCESS", 3L, "DENIED", 1L));
        buckets.put(Instant.parse("2026-01-01T11:00:00Z"), Map.of("DETECTED", 2L));
        String svg = Charts.eventsByHour(buckets);
        assertThat(svg).startsWith("<svg").endsWith("</svg>")
                .contains("class=\"ok\"><title>10:00 ok: 3</title>")
                .contains("class=\"denied\"><title>10:00 denied: 1</title>")
                .contains("class=\"other\"><title>11:00 other: 2</title>")
                .contains("aria-label=\"Security events per hour\"");
    }

    @Test
    void anEmptyChartStillHasItsAxis() {
        String svg = Charts.eventsByHour(Map.of());
        assertThat(svg).contains("class=\"grid\"").doesNotContain("<rect");
    }
}
