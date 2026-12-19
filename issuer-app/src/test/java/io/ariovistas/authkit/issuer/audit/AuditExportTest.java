package io.ariovistas.authkit.issuer.audit;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class AuditExportTest {

    private static final AuditLog.Event EVENT = new AuditLog.Event(7, Instant.parse("2026-02-03T04:05:06Z"),
            "login.failed", "=HYPERLINK(\"x\")", "account=bob", "DENIED", "method=pwd, note", "req-12345678");

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "plain|plain",
        "=1+1|\"'=1+1\"",
        "+cmd|\"'+cmd\"",
        "-2|\"'-2\"",
        "@sum|\"'@sum\"",
        "a,b|\"a,b\"",
        "say \"hi\"|\"say \"\"hi\"\"\""})
    void cellsAreQuotedAndFormulasDefused(String value, String expected) {
        assertThat(AuditExport.cell(value)).isEqualTo(expected);
    }

    @Test
    void nullCellsAreEmpty() {
        assertThat(AuditExport.cell(null)).isEmpty();
        assertThat(AuditExport.cell("")).isEmpty();
    }

    @Test
    void csvHasAHeaderAndOneLinePerEvent() {
        String csv = AuditExport.csv(List.of(EVENT));
        String[] lines = csv.split("\n");
        assertThat(lines).hasSize(2);
        assertThat(lines[0]).isEqualTo("id,at,type,actor,target,outcome,detail,request_id");
        assertThat(lines[1]).startsWith("7,2026-02-03T04:05:06Z,login.failed,\"'=HYPERLINK(\"\"x\"\")\",")
                .endsWith(",DENIED,\"method=pwd, note\",req-12345678");
    }

    @Test
    void jsonLinesHaveOneObjectPerLine() {
        String jsonl = AuditExport.jsonLines(List.of(EVENT, EVENT));
        assertThat(jsonl.split("\n")).hasSize(2).allSatisfy(line -> assertThat(line)
                .startsWith("{").contains("\"type\":\"login.failed\"").contains("\"requestId\":\"req-12345678\""));
    }
}
