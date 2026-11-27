package CVE.com.example.Security.App.api;

import CVE.com.example.Security.App.domain.*;
import CVE.com.example.Security.App.ingest.IngestionService;
import CVE.com.example.Security.App.source.RawVuln;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CompletableFuture;

@RestController
@RequestMapping("/api")
public class AdminController {

    private final IngestionService ingestion;
    private final IngestionRunRepository runs;
    private final ProductRepository products;
    private final VulnerabilityRepository vulns;
    private final Random random = new Random();

    public AdminController(IngestionService ingestion, IngestionRunRepository runs,
                           ProductRepository products, VulnerabilityRepository vulns) {
        this.ingestion = ingestion;
        this.runs = runs;
        this.products = products;
        this.vulns = vulns;
    }

    @GetMapping("/sync/status")
    public Map<String, Object> status() {
        return Map.of("running", ingestion.isRunning(), "recentRuns", runs.findTop30ByOrderByStartedAtDesc());
    }

    @PostMapping("/sync/run")
    public Map<String, Object> runNow() {
        if (ingestion.isRunning()) return Map.of("started", false, "reason", "A sync is already running");
        CompletableFuture.runAsync(ingestion::runAll);
        return Map.of("started", true);
    }

    @PostMapping("/demo/simulate")
    public ResponseEntity<?> simulate(@RequestParam(required = false) String product) {
        ingestion.ensureProducts();
        Product p = (product != null && !product.isBlank())
                ? products.findByName(product).orElse(null)
                : products.findAll().stream().skip(random.nextInt((int) Math.max(1, products.count()))).findFirst().orElse(null);
        if (p == null) return ResponseEntity.badRequest().body(Map.of("error", "Unknown product"));

        String[][] kinds = {
                {"CRITICAL", "9.8", "Remote code execution via crafted request"},
                {"HIGH", "8.1", "Authentication bypass in management interface"},
                {"HIGH", "7.5", "Denial of service through resource exhaustion"},
                {"MEDIUM", "5.4", "Information disclosure in error handling"}};
        String[] k = kinds[random.nextInt(kinds.length)];
        String id = "CVE-2026-" + (90000 + random.nextInt(9999));
        String description = k[2] + " in " + p.getName() + ". An unauthenticated attacker could exploit this "
                + "issue over the network. (Simulated entry for demo purposes.)";
        Instant now = Instant.now();
        double score = Double.parseDouble(k[1]);

        ingestion.upsert(p, new RawVuln(
                id,
                null,
                k[2] + " in " + p.getName(),
                description,
                score,
                k[0],
                now,
                now,
                "SIMULATED",
                List.of("https://nvd.nist.gov/vuln/detail/" + id)
        ));
        return vulns.findByCveIdAndProduct(id, p)
                .<ResponseEntity<?>>map(v -> ResponseEntity.ok(Dtos.VulnDto.from(v)))
                .orElse(ResponseEntity.internalServerError().build());
    }
}
