package CVE.com.example.Security.App.source;

import java.time.Instant;
import java.util.List;

public record RawVuln(
        String cveId,
        String cweId,
        String title,
        String description,
        Double cvss,
        String severity,
        Instant published,
        Instant modified,
        String source,
        List<String> refs,
        String affectedVersionsJson) {

    public RawVuln(
            String cveId,
            String cweId,
            String title,
            String description,
            Double cvss,
            String severity,
            Instant published,
            Instant modified,
            String source,
            List<String> refs
    ) {
        this(
                cveId, cweId, title, description, cvss,
                severity, published, modified, source, refs, null
        );
    }

    public RawVuln withSource(String newSource) {
        return new RawVuln(
                cveId, cweId, title, description, cvss,
                severity, published, modified, newSource, refs,
                affectedVersionsJson
        );
    }

    public static String severityFromScore(Double score) {
        if (score == null) return "UNKNOWN";
        if (score >= 9.0) return "CRITICAL";
        if (score >= 7.0) return "HIGH";
        if (score >= 4.0) return "MEDIUM";
        if (score > 0.0) return "LOW";
        return "NONE";
    }

    public static String shorten(String text, int max) {
        if (text == null) return null;
        String t = text.replaceAll("\\s+", " ").trim();
        return t.length() <= max ? t : t.substring(0, max - 1) + "…";
    }
}
