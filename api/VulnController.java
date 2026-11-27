
package CVE.com.example.Security.App.api;

import CVE.com.example.Security.App.config.VulnwatchProperties;
import CVE.com.example.Security.App.domain.Product;
import CVE.com.example.Security.App.domain.ProductRepository;
import CVE.com.example.Security.App.domain.Vulnerability;
import CVE.com.example.Security.App.domain.VulnerabilityRepository;
import CVE.com.example.Security.App.service.VersionAssessmentService;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.List;

@RestController
@RequestMapping("/api")
public class VulnController {

    private final VulnerabilityRepository repo;
    private final ProductRepository products;
    private final VulnwatchProperties vulnwatchProperties;
    private final VersionAssessmentService versionAssessmentService;

    public VulnController(
            VulnerabilityRepository repo,
            ProductRepository products,
            VulnwatchProperties vulnwatchProperties,
            VersionAssessmentService versionAssessmentService) {

        this.repo = repo;
        this.products = products;
        this.vulnwatchProperties = vulnwatchProperties;
        this.versionAssessmentService = versionAssessmentService;
    }

    @GetMapping("/products")
    public List<Product> products() {
        return products.findAll().stream()
                .filter(product -> vulnwatchProperties.products().stream()
                        .anyMatch(config -> config.name().equals(product.getName())))
                .toList();
    }

    @GetMapping("/configured-products")
    public List<VulnwatchProperties.ProductConfig> configuredProducts() {
        return vulnwatchProperties.products();
    }

    @GetMapping("/vulns")
    public Dtos.PageDto<Dtos.VulnDto> list(
            @RequestParam(required = false) String product,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String source,
            @RequestParam(required = false) String q,
            @RequestParam(required = false) Boolean kev,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(defaultValue = "date") String sort) {

        Specification<Vulnerability> spec = (root, query, cb) -> {
            List<Predicate> ps = new ArrayList<>();

            if (has(product))
                ps.add(cb.equal(root.get("product").<String>get("name"), product));

            if (has(severity))
                ps.add(cb.equal(
                        cb.upper(root.<String>get("severity")),
                        severity.toUpperCase()));

            if (has(source))
                ps.add(cb.equal(root.<String>get("source"), source));

            if (Boolean.TRUE.equals(kev))
                ps.add(cb.isTrue(root.<Boolean>get("kev")));

            if (has(q)) {
                String like = "%" + q.toLowerCase() + "%";

                ps.add(cb.or(
                        cb.like(cb.lower(root.<String>get("cveId")), like),
                        cb.like(cb.lower(root.<String>get("title")), like),
                        cb.like(cb.lower(root.<String>get("description")), like)
                ));
            }

            return cb.and(ps.toArray(new Predicate[0]));
        };

        Sort order = switch (sort) {
            case "cvss" -> Sort.by(
                    Sort.Order.desc("cvssScore").nullsLast());
            case "seen" -> Sort.by(
                    Sort.Order.desc("firstSeenAt").nullsLast());
            default -> Sort.by(
                    Sort.Order.desc("publishedAt").nullsLast());
        };

        Page<Vulnerability> result = repo.findAll(
                spec,
                PageRequest.of(
                        Math.max(page, 0),
                        Math.min(Math.max(size, 1), 100),
                        order
                )
        );

        return new Dtos.PageDto<>(
                result.getContent().stream()
                        .map(Dtos.VulnDto::from)
                        .toList(),
                result.getNumber(),
                result.getSize(),
                result.getTotalElements(),
                result.getTotalPages()
        );
    }

    @GetMapping("/vulns/{id}")
    public ResponseEntity<Dtos.VulnDto> one(@PathVariable Long id) {
        return repo.findById(id)
                .map(v -> ResponseEntity.ok(Dtos.VulnDto.from(v)))
                .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/vulns/version-assessment")
    public ResponseEntity<?> assessVersion(
            @RequestParam String product,
            @RequestParam String version) {

        try {
            VersionAssessmentService.AssessmentResult result =
                    versionAssessmentService.assess(product, version);

            return ResponseEntity.ok(result);

        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(
                    java.util.Map.of("error", e.getMessage())
            );
        }
    }

    private static boolean has(String s) {
        return s != null && !s.isBlank();
    }
}
