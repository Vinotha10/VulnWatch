package CVE.com.example.Security.App.ingest;

import CVE.com.example.Security.App.config.VulnwatchProperties;
import CVE.com.example.Security.App.config.VulnwatchProperties.ProductConfig;
import CVE.com.example.Security.App.domain.*;
import CVE.com.example.Security.App.source.CweCatalogService;
import CVE.com.example.Security.App.source.KevService;
import CVE.com.example.Security.App.source.RawVuln;
import CVE.com.example.Security.App.source.VulnerabilitySource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
public class IngestionService {

    private static final Logger log = LoggerFactory.getLogger(IngestionService.class);

    public enum Result { NEW, UPDATED, UNCHANGED }

    private final VulnwatchProperties props;
    private final ProductRepository products;
    private final VulnerabilityRepository vulns;
    private final IngestionRunRepository runs;
    private final List<VulnerabilitySource> sources;
    private final KevService kev;
    private final ApplicationEventPublisher events;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final CweCatalogService cweCatalog;

    public IngestionService(
            VulnwatchProperties props,
            ProductRepository products,
            VulnerabilityRepository vulns,
            IngestionRunRepository runs,
            List<VulnerabilitySource> sources,
            KevService kev,
            ApplicationEventPublisher events, CweCatalogService cweCatalog) {

        this.props = props;
        this.products = products;
        this.vulns = vulns;
        this.runs = runs;
        this.sources = sources;
        this.kev = kev;
        this.events = events;
        this.cweCatalog = cweCatalog;
    }

    public boolean isRunning() {
        return running.get();
    }

    public void ensureProducts() {
        for (ProductConfig pc : props.products()) {
            products.findByName(pc.name()).orElseGet(() -> {
                Product p = new Product();
                p.setName(pc.name());
                p.setCpe(pc.cpe());
                p.setKeyword(pc.keyword());
                return products.save(p);
            });
        }
    }

    public boolean runAll() {
        if (!running.compareAndSet(false, true)) return false;
        try {
            log.info("=== Sync started ===");
            ensureProducts();
            kev.refresh();
            log.info("KEV TEST - Catalog contains {} CVEs",
                    kev.ids().size());

            log.info("KEV TEST - Log4Shell present: {}",
                    kev.contains("CVE-2021-44228"));
            for (ProductConfig pc : props.products()) {
                runProduct(pc);
            }

            applyKev();
            log.info("=== Sync finished ===");
        } catch (Exception e) {
            log.error("Sync crashed", e);
        } finally {
            running.set(false);
        }
        return true;
    }

    private void runProduct(ProductConfig pc) {
        Product product = products.findByName(pc.name()).orElseThrow();
        for (VulnerabilitySource src : sources) {
            IngestionRun run = new IngestionRun();
            run.setProduct(pc.name());
            run.setSource(src.name());
            run.setStartedAt(Instant.now());
            try {
                Instant since = null;
                List<RawVuln> raws = src.fetch(pc, since);
                int created = 0;
                for (RawVuln raw : raws) {
                    if (upsert(product, raw) == Result.NEW) created++;
                }
                run.setFetched(raws.size());
                run.setNewCount(created);
                run.setStatus("SUCCESS");
                if (created > 0) log.info("{} / {}: {} new", pc.name(), src.name(), created);
            } catch (Exception e) {
                run.setStatus("FAILED");
                run.setMessage(RawVuln.shorten(e.toString(), 900));
                log.warn("{} / {} failed: {}", pc.name(), src.name(), e.toString());
            }
            run.setFinishedAt(Instant.now());
            runs.save(run);
        }
    }

    public Result upsert(Product product, RawVuln r) {

        if (r.cveId() == null || r.cveId().isBlank()) {
            return Result.UNCHANGED;
        }

        Optional<Vulnerability> existing =
                vulns.findByCveIdAndProduct(r.cveId(), product);

        String severity = r.cvss() != null
                ? RawVuln.severityFromScore(r.cvss())
                : r.severity();

        String refs = r.refs() == null || r.refs().isEmpty()
                ? null
                : String.join("\n", r.refs());

        if (existing.isEmpty()) {

            Vulnerability v = new Vulnerability();
            v.setCveId(r.cveId());
            v.setProduct(product);
            v.setCweId(r.cweId());
            v.setVulnerabilityName(cweCatalog.getName(r.cweId()));
            v.setTitle(r.title());
            v.setDescription(
                    r.description() == null ? "" : r.description()
            );
            v.setCvssScore(r.cvss());
            v.setSeverity(
                    severity == null ? "UNKNOWN" : severity
            );
            v.setPublishedAt(r.published());
            v.setLastModifiedAt(r.modified());
            v.setFirstSeenAt(Instant.now());
            v.setKev(kev.contains(r.cveId()));
            v.setSource(r.source());
            v.setReferenceLinks(refs);
            v.setAffectedVersionsJson(r.affectedVersionsJson());

            try {
                v = vulns.save(v);
            } catch (DataIntegrityViolationException e) {
                return Result.UNCHANGED;
            }

            events.publishEvent(
                    new VulnerabilityEvent(v.getId(), true)
            );
            return Result.NEW;
        }

        Vulnerability v = existing.get();
        boolean changed = false;

        if (r.affectedVersionsJson() != null
                && !r.affectedVersionsJson().isBlank()
                && !r.affectedVersionsJson().equals(v.getAffectedVersionsJson())) {

            v.setAffectedVersionsJson(r.affectedVersionsJson());
            changed = true;
        }

        boolean newer = r.modified() != null
                && (v.getLastModifiedAt() == null
                || r.modified().isAfter(v.getLastModifiedAt()));

        if (v.getCvssScore() == null && r.cvss() != null) {

            v.setCvssScore(r.cvss());
            v.setSeverity(severity);
            changed = true;
        }

        boolean authoritative =
                "NVD".equals(r.source());

        if (r.cweId() != null && !r.cweId().isBlank()) {

            String officialName = cweCatalog.getName(r.cweId());

            if (!officialName.startsWith("Unclassified")) {

                if (!r.cweId().equals(v.getCweId())
                        || !officialName.equals(v.getVulnerabilityName())) {

                    v.setCweId(r.cweId());
                    v.setVulnerabilityName(officialName);
                    changed = true;
                }
            }
        }

        if (authoritative && newer) {

            if (r.description() != null
                    && !r.description().isBlank()) {
                v.setDescription(r.description());
                changed = true;
            }

            if (r.title() != null && !r.title().isBlank()) {
                v.setTitle(r.title());
                changed = true;
            }

            if (r.cvss() != null) {
                v.setCvssScore(r.cvss());
                v.setSeverity(severity);
                changed = true;
            }

            if (r.modified() != null) {
                v.setLastModifiedAt(r.modified());
                changed = true;
            }

            if (refs != null) {
                v.setReferenceLinks(refs);
                changed = true;
            }
        }

        if (v.getReferenceLinks() == null && refs != null) {
            v.setReferenceLinks(refs);
            changed = true;
        }

        if (!changed) {
            return Result.UNCHANGED;
        }

        vulns.save(v);

        events.publishEvent(
                new VulnerabilityEvent(v.getId(), false)
        );

        return Result.UPDATED;
    }

    private void applyKev() {
        if (kev.ids().isEmpty()) {
            log.warn("KEV catalog is empty. Skipping KEV matching.");
            return;
        }

        List<Vulnerability> matches =
                vulns.findByKevFalseAndCveIdIn(kev.ids());

        for (Vulnerability v : matches) {
            v.setKev(true);
            vulns.save(v);
            events.publishEvent(
                    new VulnerabilityEvent(v.getId(), false)
            );
        }

        log.info("KEV matching completed. {} vulnerabilities marked as KEV.",
                matches.size());
    }
}
