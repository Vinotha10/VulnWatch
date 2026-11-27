
package CVE.com.example.Security.App.dynamic;

import tools.jackson.databind.JsonNode;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

@Service
public class DynamicVersionAssessmentService {

    private static final Pattern NUMERIC_VERSION =
            Pattern.compile("\\d+(\\.\\d+)*");

    public enum Status {
        AFFECTED,
        NOT_AFFECTED,
        UNKNOWN,
        NOT_APPLICABLE
    }

    public record Assessment(Status status, String reason) {}

    public Assessment assess(
            JsonNode configurations,
            String product,
            String version
    ) {
        validate(product, version);

        if (configurations == null
                || !configurations.isArray()
                || configurations.isEmpty()) {
            return unknown("NVD configuration is unavailable.");
        }

        List<Assessment> alternatives = new ArrayList<>();

        for (JsonNode configuration : configurations) {
            JsonNode nodes = configuration.path("nodes");

            if (!nodes.isArray() || nodes.isEmpty()) {
                alternatives.add(unknown(
                        "NVD configuration has no usable nodes."
                ));
                continue;
            }

            boolean and = "AND".equalsIgnoreCase(
                    configuration.path("operator").asString("OR")
            );

            Assessment result = evaluateNodes(
                    nodes, product, version, and
            );

            if (configuration.path("negate").asBoolean(false)) {
                result = negate(result);
            }

            alternatives.add(result);
        }

        return combine(alternatives, false);
    }

    private Assessment negate(Assessment assessment) {
        return switch (assessment.status()) {
            case AFFECTED -> notAffected(
                    "NVD configuration is negated."
            );
            case NOT_AFFECTED -> affected(
                    "NVD configuration is negated."
            );
            case UNKNOWN -> assessment;
            case NOT_APPLICABLE -> assessment;
        };
    }

    private Assessment evaluateNode(
            JsonNode node,
            String product,
            String version
    ) {
        List<Assessment> conditions = new ArrayList<>();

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

        boolean and = "AND".equalsIgnoreCase(
                node.path("operator").asString("OR")
        );

        Assessment result = combine(conditions, and);

        if (node.path("negate").asBoolean(false)) {
            result = switch (result.status()) {
                case AFFECTED -> notAffected(
                        "NVD configuration is negated."
                );
                case NOT_AFFECTED -> affected(
                        "NVD configuration is negated."
                );
                case UNKNOWN -> result;
                case NOT_APPLICABLE -> result;
            };
        }

        return result;
    }

    private Assessment evaluateNodes(
            JsonNode nodes,
            String product,
            String version,
            boolean and
    ) {
        List<Assessment> conditions = new ArrayList<>();

        for (JsonNode node : nodes) {
            conditions.add(evaluateNode(node, product, version));
        }

        return combine(conditions, and);
    }

    private Assessment evaluateCpeMatch(
            JsonNode match,
            String product,
            String version
    ) {
        String criteria = match.path("criteria").asString("");

        if (criteria.isBlank()) {
            return unknown("NVD CPE criteria is missing.");
        }

        String[] parts = criteria.split(":", -1);

        if (parts.length < 6) {
            return unknown("Invalid NVD CPE criteria.");
        }

        String vendor = parts[3];
        String cpeProduct = parts[4];
        String cpeVersion = parts[5];

        if (!matchesProduct(vendor, cpeProduct, product)) {
            return notApplicable(
                    "CPE configuration belongs to another product."
            );
        }

        if (!match.path("vulnerable").asBoolean(false)) {
            return unknown(
                    "Additional environment information is required."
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

        boolean hasRange = startIncluding != null
                || startExcluding != null
                || endIncluding != null
                || endExcluding != null;

        if (!hasRange
                && !"*".equals(cpeVersion)
                && !"-".equals(cpeVersion)) {

            if (!validVersion(cpeVersion)) {
                return unknown("Unsupported CPE version format.");
            }

            return compareVersions(version, cpeVersion) == 0
                    ? affected("Exact CPE version matches.")
                    : notAffected("Exact CPE version does not match.");
        }

        if (!hasRange) {
            return unknown(
                    "Wildcard CPE has no explicit version boundaries."
            );
        }

        if (startIncluding != null) {
            if (!validVersion(startIncluding)) {
                return unknown("Invalid inclusive start version.");
            }

            if (compareVersions(version, startIncluding) < 0) {
                return notAffected("Below affected version range.");
            }
        }

        if (startExcluding != null) {
            if (!validVersion(startExcluding)) {
                return unknown("Invalid exclusive start version.");
            }

            if (compareVersions(version, startExcluding) <= 0) {
                return notAffected("Below exclusive start boundary.");
            }
        }

        if (endIncluding != null) {
            if (!validVersion(endIncluding)) {
                return unknown("Invalid inclusive end version.");
            }

            if (compareVersions(version, endIncluding) > 0) {
                return notAffected("Above affected version range.");
            }
        }

        if (endExcluding != null) {
            if (!validVersion(endExcluding)) {
                return unknown("Invalid exclusive end version.");
            }

            if (compareVersions(version, endExcluding) >= 0) {
                return notAffected(
                        "At or above exclusive end boundary."
                );
            }
        }

        return affected("Selected version falls within NVD range.");
    }

    private boolean matchesProduct(
            String vendor,
            String cpeProduct,
            String product
    ) {
        String normalized = product.toLowerCase();

        if (normalized.contains("tomcat")) {
            return "apache".equalsIgnoreCase(vendor)
                    && "tomcat".equalsIgnoreCase(cpeProduct);
        }

        if (normalized.contains("postgresql")) {
            return "postgresql".equalsIgnoreCase(vendor)
                    && "postgresql".equalsIgnoreCase(cpeProduct);
        }

        return false;
    }

    private Assessment combine(
            List<Assessment> values,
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
                return affected("All AND conditions are satisfied.");
            }

            return unknown(
                    "One or more AND conditions are unknown."
            );
        }

        if (values.stream().anyMatch(
                e -> e.status() == Status.AFFECTED)) {
            return affected("An OR condition is satisfied.");
        }

        List<Assessment> applicable = values.stream()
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

            if (comparison != 0) {
                return comparison;
            }
        }

        return 0;
    }

    private boolean validVersion(String version) {
        return version != null
                && NUMERIC_VERSION.matcher(version).matches();
    }

    private void validate(String product, String version) {
        if (product == null
                || (!product.toLowerCase().contains("tomcat")
                && !product.toLowerCase().contains("postgresql"))) {
            throw new IllegalArgumentException(
                    "Only Apache Tomcat and PostgreSQL are supported."
            );
        }

        if (!validVersion(version)) {
            throw new IllegalArgumentException(
                    "Use a numeric dotted version, such as 9.0.100 or 16.4."
            );
        }
    }

    private Assessment affected(String reason) {
        return new Assessment(Status.AFFECTED, reason);
    }

    private Assessment notAffected(String reason) {
        return new Assessment(Status.NOT_AFFECTED, reason);
    }

    private Assessment unknown(String reason) {
        return new Assessment(Status.UNKNOWN, reason);
    }

    private Assessment notApplicable(String reason) {
        return new Assessment(Status.NOT_APPLICABLE, reason);
    }
}
