
package CVE.com.example.Security.App.service;

import CVE.com.example.Security.App.api.Dtos;
import CVE.com.example.Security.App.config.VulnwatchProperties;
import CVE.com.example.Security.App.domain.Vulnerability;
import CVE.com.example.Security.App.domain.VulnerabilityRepository;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

@Service
public class VersionAssessmentService {

    private static final Pattern NUMERIC_VERSION =
            Pattern.compile("\\d+(\\.\\d+)*");

    private final VulnerabilityRepository repo;
    private final VulnwatchProperties props;
    private final JsonMapper mapper = JsonMapper.builder().build();

    public VersionAssessmentService(
            VulnerabilityRepository repo,
            VulnwatchProperties props) {
        this.repo = repo;
        this.props = props;
    }

    public enum Status {
        AFFECTED,
        NOT_AFFECTED,
        UNKNOWN,
        NOT_APPLICABLE
    }

    public record AssessmentRow(
            Dtos.VulnDto vulnerability,
            Status status,
            String reason
    ) {}

    public record AssessmentResult(
            String product,
            String version,
            long affected,
            long notAffected,
            long unknown,
            List<AssessmentRow> results
    ) {}

    public AssessmentResult assess(String product, String version) {

        validate(product, version);

        List<Vulnerability> vulnerabilities = repo.findAll(
                (root, query, cb) ->
                        cb.like(
                                cb.lower(root.get("product").get("name")),
                                product.toLowerCase() + "%"
                        )
        );
        long affected = 0;
        long notAffected = 0;
        long unknown = 0;

        List<AssessmentRow> results = new ArrayList<>();

        for (Vulnerability vulnerability : vulnerabilities) {

            Status status = Status.UNKNOWN;
            String reason = "NVD version configuration unavailable.";

            String json = vulnerability.getAffectedVersionsJson();

            if (json != null && !json.isBlank()) {
                try {
                    JsonNode configurations = mapper.readTree(json);

                    Evaluation evaluation =
                            evaluateConfigurations(
                                    configurations,
                                    product,
                                    version
                            );

                    status = evaluation.status();
                    reason = evaluation.reason();

                } catch (Exception e) {
                    status = Status.UNKNOWN;
                    reason = "Unable to interpret NVD configuration.";
                }
            }

            switch (status) {
                case AFFECTED -> affected++;
                case NOT_AFFECTED -> notAffected++;
                case UNKNOWN, NOT_APPLICABLE -> unknown++;
            }

            Status displayStatus = status == Status.NOT_APPLICABLE
                    ? Status.UNKNOWN
                    : status;

            String displayReason = status == Status.NOT_APPLICABLE
                    ? "No matching vulnerable CPE configuration for this product."
                    : reason;

            results.add(new AssessmentRow(
                    Dtos.VulnDto.from(vulnerability),
                    displayStatus,
                    displayReason
            ));
        }

        return new AssessmentResult(
                product,
                version,
                affected,
                notAffected,
                unknown,
                results
        );
    }

    private Evaluation evaluateConfigurations(
            JsonNode configurations,
            String product,
            String version
    ) {
        if (configurations == null || !configurations.isArray()
                || configurations.isEmpty()) {
            return unknown("No usable NVD configuration.");
        }

        List<Evaluation> alternatives = new ArrayList<>();

        for (JsonNode configuration : configurations) {

            JsonNode nodes = configuration.path("nodes");

            if (!nodes.isArray() || nodes.isEmpty()) {
                alternatives.add(unknown(
                        "NVD configuration has no nodes."
                ));
                continue;
            }

            alternatives.add(combine(
                    nodes,
                    product,
                    version,
                    true
            ));
        }

        return combineEvaluations(alternatives, false);
    }

    private Evaluation evaluateNode(
            JsonNode node,
            String product,
            String version
    ) {
        List<Evaluation> conditions = new ArrayList<>();

        JsonNode matches = node.path("cpeMatch");

        if (matches.isArray()) {
            for (JsonNode match : matches) {
                conditions.add(evaluateCpeMatch(
                        match, product, version
                ));
            }
        }

        JsonNode children = node.path("children");

        if (children.isArray()) {
            for (JsonNode child : children) {
                conditions.add(evaluateNode(
                        child, product, version
                ));
            }
        }

        if (conditions.isEmpty()) {
            return unknown("NVD node contains no usable conditions.");
        }

        String operator = node.path("operator").asString("OR");
        boolean isAnd = "AND".equalsIgnoreCase(operator);

        Evaluation result = combineEvaluations(conditions, isAnd);

        if (node.path("negate").asBoolean(false)) {
            result = switch (result.status()) {
                case AFFECTED -> notAffected(
                        "NVD configuration is negated."
                );
                case NOT_AFFECTED -> affected(
                        "NVD configuration is negated."
                );
                case UNKNOWN -> result;
                case NOT_APPLICABLE -> null;
            };
        }

        return result;
    }

    private Evaluation combine(
            JsonNode nodes,
            String product,
            String version,
            boolean and
    ) {
        List<Evaluation> conditions = new ArrayList<>();

        for (JsonNode node : nodes) {
            conditions.add(evaluateNode(node, product, version));
        }

        return combineEvaluations(conditions, and);
    }

    private Evaluation evaluateCpeMatch(
            JsonNode match,
            String product,
            String version
    ) {
        if (!match.path("vulnerable").asBoolean(false)) {
            return unknown(
                    "Non-vulnerable CPE condition requires additional environment data."
            );
        }

        String criteria = match.path("criteria").asString("");

        if (criteria.isBlank()) {
            return unknown("CPE criteria missing.");
        }

        String[] parts = criteria.split(":", -1);

        if (parts.length < 6) {
            return unknown("Invalid CPE criteria.");
        }

        String vendor = parts[3];
        String cpeProduct = parts[4];
        String cpeVersion = parts[5];

        if (!matchesProduct(vendor, cpeProduct, product)) {
            return notApplicable(
                    "CPE configuration belongs to another product."
            );
        }

        String startIncluding =
                match.path("versionStartIncluding").asString(null);

        String startExcluding =
                match.path("versionStartExcluding").asString(null);

        String endIncluding =
                match.path("versionEndIncluding").asString(null);

        String endExcluding =
                match.path("versionEndExcluding").asString(null);

        if (startIncluding == null
                && startExcluding == null
                && endIncluding == null
                && endExcluding == null
                && !"*".equals(cpeVersion)
                && !"-".equals(cpeVersion)) {

            if (!validVersion(cpeVersion) || !validVersion(version)) {
                return unknown("Unsupported exact version format.");
            }

            return compareVersions(version, cpeVersion) == 0
                    ? affected("Exact CPE version matches.")
                    : notAffected("Exact CPE version does not match.");
        }

        if (!validVersion(version)) {
            return unknown("Selected version format is unsupported.");
        }

        if (startIncluding != null) {
            if (!validVersion(startIncluding))
                return unknown("Invalid inclusive start version.");

            if (compareVersions(version, startIncluding) < 0)
                return notAffected("Below affected version range.");
        }

        if (startExcluding != null) {
            if (!validVersion(startExcluding))
                return unknown("Invalid exclusive start version.");

            if (compareVersions(version, startExcluding) <= 0)
                return notAffected("Below exclusive start boundary.");
        }

        if (endIncluding != null) {
            if (!validVersion(endIncluding))
                return unknown("Invalid inclusive end version.");

            if (compareVersions(version, endIncluding) > 0)
                return notAffected("Above affected version range.");
        }

        if (endExcluding != null) {
            if (!validVersion(endExcluding))
                return unknown("Invalid exclusive end version.");

            if (compareVersions(version, endExcluding) >= 0)
                return notAffected("At or above exclusive end boundary.");
        }

        if (startIncluding == null && startExcluding == null
                && endIncluding == null && endExcluding == null) {
            return unknown(
                    "Wildcard CPE has no explicit version boundaries."
            );
        }

        return affected("Selected version falls within NVD range.");
    }

    private boolean matchesProduct(
            String vendor,
            String cpeProduct,
            String product) {

        VulnwatchProperties.ProductConfig config =
                findConfiguredProduct(product);

        if (config == null || config.cpe() == null) {
            return false;
        }

        String[] cpeParts = config.cpe().split(":", -1);

        if (cpeParts.length < 5) {
            return false;
        }

        String configuredVendor = cpeParts[3];
        String configuredProduct = cpeParts[4];

        return configuredVendor.equalsIgnoreCase(vendor)
                && configuredProduct.equalsIgnoreCase(cpeProduct);
    }

    private VulnwatchProperties.ProductConfig findConfiguredProduct(
            String product) {

        return props.products().stream()
                .filter(config ->
                        config.name() != null
                                && config.name().equalsIgnoreCase(product))
                .findFirst()
                .orElse(null);
    }

    private Evaluation combineEvaluations(
            List<Evaluation> values,
            boolean and
    ) {
        if (values.isEmpty()) {
            return unknown("No conditions to evaluate.");
        }

        if (and) {
            if (values.stream().anyMatch(
                    e -> e.status() == Status.NOT_AFFECTED)) {
                return notAffected(
                        "An AND condition is not satisfied."
                );
            }

            if (values.stream().allMatch(
                    e -> e.status() == Status.NOT_APPLICABLE)) {
                return notApplicable(
                        "No condition applies to the selected product."
                );
            }

            if (values.stream().anyMatch(
                    e -> e.status() == Status.NOT_APPLICABLE)) {
                return unknown(
                        "An AND condition requires another product."
                );
            }

            if (values.stream().allMatch(
                    e -> e.status() == Status.AFFECTED)) {
                return affected(
                        "All AND conditions are satisfied."
                );
            }

            return unknown(
                    "One or more AND conditions are unknown."
            );
        }

        if (values.stream().anyMatch(
                e -> e.status() == Status.AFFECTED)) {
            return affected("An OR condition is satisfied.");
        }

        List<Evaluation> applicable = values.stream()
                .filter(e -> e.status() != Status.NOT_APPLICABLE)
                .toList();

        if (applicable.isEmpty()) {
            return notApplicable(
                    "No matching product configuration was found."
            );
        }

        if (applicable.stream().allMatch(
                e -> e.status() == Status.NOT_AFFECTED)) {
            return notAffected(
                    "All applicable OR conditions are not satisfied."
            );
        }

        return unknown(
                "One or more applicable OR conditions are unknown."
        );
    }
    
    private int compareVersions(String first, String second) {
        String[] a = first.split("\\.");
        String[] b = second.split("\\.");

        int length = Math.max(a.length, b.length);

        for (int i = 0; i < length; i++) {
            int av = i < a.length ? Integer.parseInt(a[i]) : 0;
            int bv = i < b.length ? Integer.parseInt(b[i]) : 0;

            int comparison = Integer.compare(av, bv);

            if (comparison != 0) return comparison;
        }
        return 0;
    }

    private boolean validVersion(String version) {
        return version != null
                && NUMERIC_VERSION.matcher(version).matches();
    }

    private void validate(String product, String version) {

        if (findConfiguredProduct(product) == null) {
            throw new IllegalArgumentException(
                    "Unsupported product: " + product
            );
        }

        if (!validVersion(version)) {
            throw new IllegalArgumentException(
                    "Use a numeric dotted version, such as 9.0.100 or 17.2."
            );
        }
    }

    private Evaluation affected(String reason) {
        return new Evaluation(Status.AFFECTED, reason);
    }

    private Evaluation notAffected(String reason) {
        return new Evaluation(Status.NOT_AFFECTED, reason);
    }

    private Evaluation unknown(String reason) {
        return new Evaluation(Status.UNKNOWN, reason);
    }
    
    private Evaluation notApplicable(String reason) {
        return new Evaluation(Status.NOT_APPLICABLE, reason);
    }

    private record Evaluation(Status status, String reason) {}
}
