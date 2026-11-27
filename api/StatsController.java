package CVE.com.example.Security.App.api;

import CVE.com.example.Security.App.config.VulnwatchProperties;
import CVE.com.example.Security.App.domain.IngestionRun;
import CVE.com.example.Security.App.domain.IngestionRunRepository;
import CVE.com.example.Security.App.domain.VulnerabilityRepository;
import CVE.com.example.Security.App.ingest.IngestionService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.*;

@RestController
@RequestMapping("/api")
public class StatsController {

    private final VulnerabilityRepository repo;
    private final IngestionRunRepository runs;
    private final VulnwatchProperties props;
    private final IngestionService ingestion;

    public StatsController(VulnerabilityRepository repo, IngestionRunRepository runs,
                           VulnwatchProperties props, IngestionService ingestion) {
        this.repo = repo;
        this.runs = runs;
        this.props = props;
        this.ingestion = ingestion;
    }

    @GetMapping("/stats")
    public Dtos.StatsDto stats() {
        Map<String, Map<String, Long>> severity = new HashMap<>();
        for (Object[] r : repo.countBySeverity()) {
            severity.computeIfAbsent((String) r[0], k -> new LinkedHashMap<>())
                    .put(r[1] == null ? "UNKNOWN" : (String) r[1], ((Number) r[2]).longValue());
        }
        Map<String, Long> kev = toMap(repo.countKev());
        Map<String, Long> fresh = toMap(repo.countNewSince(Instant.now().minus(Duration.ofHours(24))));

        List<Dtos.ProductStats> productStats = new ArrayList<>();
        long total = 0;
        for (VulnwatchProperties.ProductConfig pc : props.products()) {
            Map<String, Long> bySev = severity.getOrDefault(pc.name(), Map.of());
            long productTotal = bySev.values().stream().mapToLong(Long::longValue).sum();
            total += productTotal;
            productStats.add(new Dtos.ProductStats(pc.name(), productTotal, bySev,
                    kev.getOrDefault(pc.name(), 0L), fresh.getOrDefault(pc.name(), 0L)));
        }

        Instant lastSync = runs.findFirstByStatusOrderByFinishedAtDesc("SUCCESS")
                .map(IngestionRun::getFinishedAt).orElse(null);
        return new Dtos.StatsDto(total, productStats, timeline(), lastSync, ingestion.isRunning());
    }

    private List<Map<String, Object>> timeline() {
        TreeMap<String, Map<String, Object>> byMonth = new TreeMap<>();
        for (Object[] r : repo.publishedDates()) {
            String product = (String) r[0];
            String month = YearMonth.from(((Instant) r[1]).atZone(ZoneOffset.UTC)).toString();
            Map<String, Object> point = byMonth.computeIfAbsent(month, m -> {
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("month", m);
                for (VulnwatchProperties.ProductConfig pc : props.products()) p.put(pc.name(), 0);
                return p;
            });
            point.merge(product, 1, (a, b) -> ((Integer) a) + 1);
        }
        List<Map<String, Object>> all = new ArrayList<>(byMonth.values());
        return all.size() <= 24 ? all : all.subList(all.size() - 24, all.size());
    }

    private static Map<String, Long> toMap(List<Object[]> rows) {
        Map<String, Long> m = new HashMap<>();
        for (Object[] r : rows) m.put((String) r[0], ((Number) r[1]).longValue());
        return m;
    }
}
