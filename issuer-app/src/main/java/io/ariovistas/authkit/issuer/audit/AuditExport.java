package io.ariovistas.authkit.issuer.audit;

import java.util.List;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

/** CSV and JSON Lines exports of the audit trail (plan C017). */
public final class AuditExport {

    private static final ObjectMapper JSON = JsonMapper.builder().findAndAddModules().build();

    private AuditExport() {
    }

    public static String csv(List<AuditLog.Event> events) {
        StringBuilder out = new StringBuilder("id,at,type,actor,target,outcome,detail,request_id\n");
        for (AuditLog.Event e : events) {
            out.append(e.id()).append(',').append(cell(e.at().toString())).append(',').append(cell(e.type()))
                    .append(',').append(cell(e.actor())).append(',').append(cell(e.target())).append(',')
                    .append(cell(e.outcome())).append(',').append(cell(e.detail())).append(',')
                    .append(cell(e.requestId())).append('\n');
        }
        return out.toString();
    }

    public static String jsonLines(List<AuditLog.Event> events) {
        StringBuilder out = new StringBuilder();
        for (AuditLog.Event e : events) {
            out.append(JSON.writeValueAsString(e)).append('\n');
        }
        return out.toString();
    }

    /**
     * Quotes a CSV cell. Values that a spreadsheet would read as a formula (starting with = + - @,
     * tab or carriage return) get a leading apostrophe, so an attacker-chosen login cannot run as a formula.
     */
    public static String cell(String value) {
        if (value == null) {
            return "";
        }
        String v = value;
        if (!v.isEmpty() && "=+-@\t\r".indexOf(v.charAt(0)) >= 0) {
            v = "'" + v;
        }
        if (v.contains(",") || v.contains("\"") || v.contains("\n") || v.contains("\r") || !v.equals(value)) {
            v = "\"" + v.replace("\"", "\"\"") + "\"";
        }
        return v;
    }
}
