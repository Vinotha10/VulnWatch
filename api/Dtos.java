package CVE.com.example.Security.App.api;

import CVE.com.example.Security.App.domain.Vulnerability;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;


public final class Dtos {

    private Dtos() {}

    public record VulnDto(
            Long id,
            String cveId,
            String product,
            String title,
            String description,
            String cweId,
            String vulnerabilityName,
            Double cvssScore,
            String severity,
            Instant publishedAt,
            Instant lastModifiedAt,
            Instant firstSeenAt,
            boolean kev,
            String source,
            List<String> references
    ) {

        public static VulnDto from(Vulnerability v) {
            return new VulnDto(
                    v.getId(),
                    v.getCveId(),
                    v.getProduct().getName(),
                    v.getTitle(),
                    v.getDescription(),
                    v.getCweId(),
                    v.getVulnerabilityName(),
                    v.getCvssScore(),
                    v.getSeverity(),
                    v.getPublishedAt(),
                    v.getLastModifiedAt(),
                    v.getFirstSeenAt(),
                    v.isKev(),
                    v.getSource(),
                    lines(v.getReferenceLinks())
            );
        }

        private static List<String> lines(String s) {
            if (s == null || s.isBlank()) return List.of();

            return Arrays.stream(s.split("\n"))
                    .map(String::trim)
                    .filter(x -> !x.isEmpty())
                    .toList();
        }
    }

    public record PageDto<T>(List<T> content, int page, int size, long totalElements, int totalPages) {}

    public record ProductStats(String product, long total, Map<String, Long> bySeverity, long kev, long newLast24h) {}

    public record StatsDto(long totalVulns, List<ProductStats> products, List<Map<String, Object>> timeline,
                           Instant lastSync, boolean syncing) {}

    public record ChatRequest(String question) {}

    public record ChatResponse(List<String> relatedIds) {}
}
