package CVE.com.example.Security.App.source;

import CVE.com.example.Security.App.config.NvdProperties;
import CVE.com.example.Security.App.config.VulnwatchProperties.ProductConfig;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.apache.maven.artifact.versioning.ComparableVersion;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.util.UriBuilder;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

@Component
public class NvdSource implements VulnerabilitySource {

    private static final Logger log = LoggerFactory.getLogger(NvdSource.class);
    private static final DateTimeFormatter NVD_DATE =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS").withZone(ZoneOffset.UTC);

    private final RestClient rest;
    private final NvdProperties props;

    public NvdSource(NvdProperties props) {
        this.props = props;
        RestClient.Builder builder = RestClient.builder()
                .baseUrl(props.baseUrl())
                .defaultHeader("User-Agent", "VulnWatch/1.0");
        if (props.hasKey()) {
            builder.defaultHeader("apiKey", props.apiKey());
        }
        this.rest = builder.build();
    }

    @Override
    public String name() {
        return "NVD";
    }

    @Override
    public List<RawVuln> fetch(ProductConfig p, Instant sinceIn) throws Exception {
        boolean hasCpe = notBlank(p.cpe());
        boolean hasKeyword = notBlank(p.keyword());
        if (!hasCpe && !hasKeyword) return List.of();

        final Instant since = (sinceIn != null && Duration.between(sinceIn, Instant.now()).toDays() < 119)
                ? sinceIn : null;

        List<RawVuln> out = new ArrayList<>();
        int start = 0;
        int total = Integer.MAX_VALUE;
        while (start < total) {
            final int startIndex = start;
            NvdResponse resp = query(b -> {
                b.queryParam("resultsPerPage", 200).queryParam("startIndex", startIndex);
                if (hasCpe) {
                    b.queryParam("virtualMatchString", fullCpe(p.cpe()));
                    if (notBlank(p.versionStart())) {
                        b.queryParam("versionStart", p.versionStart()).queryParam("versionStartType", "including");
                    }
                    if (notBlank(p.versionEnd())) {
                        b.queryParam("versionEnd", p.versionEnd()).queryParam("versionEndType", "excluding");
                    }
                } else {
                    b.queryParam("keywordSearch", p.keyword());
                }
                if (since != null) {
                    b.queryParam("lastModStartDate", NVD_DATE.format(since))
                            .queryParam("lastModEndDate", NVD_DATE.format(Instant.now()));
                }
            });
            if (resp == null || resp.vulnerabilities() == null) break;
            total = resp.totalResults();
            for (Item item : resp.vulnerabilities()) {
                if (item.cve() != null) out.add(toRaw(item.cve()));
            }
            if (resp.vulnerabilities().isEmpty()) break;
            start += resp.vulnerabilities().size();
        }
        log.info("NVD: {} entries for {}", out.size(), p.name());
        return out;
    }

    public List<NvdMavenFinding> fetchMavenDependencyWithApplicability(
            String groupId,
            String artifactId,
            String version) throws InterruptedException {

        if (!notBlank(groupId) || !notBlank(artifactId) || !notBlank(version)) {
            return List.of();
        }

        String keyword = groupId + ":" + artifactId + " " + version;
        NvdResponse response = query(b -> b
                .queryParam("keywordSearch", keyword)
                .queryParam("resultsPerPage", 200));

        if (response == null || response.vulnerabilities() == null) {
            return List.of();
        }

        List<NvdMavenFinding> results = new ArrayList<>();

        for (Item item : response.vulnerabilities()) {
            if (item.cve() == null) {
                continue;
            }

            ApplicabilityAssessment assessment =
                    assessMavenApplicability(item.cve(), groupId, artifactId, version);

            if (assessment == ApplicabilityAssessment.NOT_AFFECTED) {
                continue;
            }

            results.add(new NvdMavenFinding(
                    toRaw(item.cve()),
                    assessment == ApplicabilityAssessment.CONFIRMED_AFFECTED
                            ? "CONFIRMED_AFFECTED"
                            : "CANDIDATE_UNVERIFIED"
            ));
        }

        log.info("NVD: {} applicable/candidate entries for Maven dependency {}:{}:{}",
                results.size(), groupId, artifactId, version);

        return results;
    }

    public List<RawVuln> fetchMavenDependency(
            String groupId,
            String artifactId,
            String version) throws InterruptedException {

        return fetchMavenDependencyWithApplicability(groupId, artifactId, version)
                .stream()
                .map(NvdMavenFinding::vulnerability)
                .toList();
    }

    public record NvdMavenFinding(RawVuln vulnerability, String applicability) {}

    private enum ApplicabilityAssessment {
        CONFIRMED_AFFECTED,
        CANDIDATE_UNVERIFIED,
        NOT_AFFECTED
    }

    private ApplicabilityAssessment assessMavenApplicability(
            Cve cve, String groupId, String artifactId, String version) {

        JsonNode configurations = cve.configurations();
        if (configurations == null || configurations.isNull()) {
            return ApplicabilityAssessment.CANDIDATE_UNVERIFIED;
        }

        List<JsonNode> matches = new ArrayList<>();
        collectCpeMatches(configurations, matches);

        if (matches.isEmpty()) {
            return ApplicabilityAssessment.CANDIDATE_UNVERIFIED;
        }

        boolean exactProductSeen = false;
        boolean possibleProductSeen = false;
        boolean versionMatched = false;
        boolean simpleCriteria = matches.size() == 1;

        for (JsonNode match : matches) {
            if (!match.path("vulnerable").asBoolean(false)) {
                simpleCriteria = false;
                continue;
            }

            String criteria = match.path("criteria").asText("");
            ProductMatch productMatch =
                    matchCpeProduct(criteria, groupId, artifactId);

            if (!productMatch.matched()) {
                continue;
            }

            possibleProductSeen = true;
            if (productMatch.exact()) {
                exactProductSeen = true;
            } else {
                simpleCriteria = false;
            }

            if (isVersionWithinCpeRange(match, criteria, version)) {
                versionMatched = true;
            }
        }

        if (exactProductSeen && versionMatched && simpleCriteria) {
            return ApplicabilityAssessment.CONFIRMED_AFFECTED;
        }

        if (exactProductSeen && !versionMatched) {
            return ApplicabilityAssessment.NOT_AFFECTED;
        }

        if (possibleProductSeen && versionMatched) {
            return ApplicabilityAssessment.CANDIDATE_UNVERIFIED;
        }

        return ApplicabilityAssessment.CANDIDATE_UNVERIFIED;
    }

    private static void collectCpeMatches(JsonNode node, List<JsonNode> matches) {
        if (node == null || node.isNull()) {
            return;
        }

        if (node.isArray()) {
            for (JsonNode child : node) {
                collectCpeMatches(child, matches);
            }
            return;
        }

        JsonNode cpeMatch = node.get("cpeMatch");
        if (cpeMatch != null && cpeMatch.isArray()) {
            for (JsonNode match : cpeMatch) {
                matches.add(match);
            }
        }

        JsonNode nodes = node.get("nodes");
        if (nodes != null) {
            collectCpeMatches(nodes, matches);
        }
    }

    private record ProductMatch(boolean matched, boolean exact) {}

    private static ProductMatch matchCpeProduct(
            String criteria, String groupId, String artifactId) {

        if (!notBlank(criteria)) {
            return new ProductMatch(false, false);
        }

        String[] parts = criteria.split(":", -1);
        // CPE 2.3: cpe:2.3:part:vendor:product:version:...
        if (parts.length < 6 || !"cpe".equalsIgnoreCase(parts[0])) {
            return new ProductMatch(false, false);
        }

        String cpeProduct = normalize(parts[4]);
        String artifact = normalize(artifactId);
        String groupAndArtifact = normalize(groupId + artifactId);

        if (cpeProduct.isEmpty() || cpeProduct.contains("*") || cpeProduct.equals("-")) {
            return new ProductMatch(false, false);
        }

        if (cpeProduct.equals(artifact)) {
            return new ProductMatch(true, true);
        }

        if (cpeProduct.length() >= 6
                && (artifact.contains(cpeProduct)
                || groupAndArtifact.contains(cpeProduct))) {
            return new ProductMatch(true, false);
        }

        return new ProductMatch(false, false);
    }

    private static String normalize(String value) {
        if (value == null) {
            return "";
        }
        return value.toLowerCase()
                .replaceAll("[^a-z0-9]", "");
    }

    private static boolean isVersionWithinCpeRange(
            JsonNode match, String criteria, String dependencyVersion) {

        String[] parts = criteria.split(":", -1);
        String cpeVersion = parts.length > 5 ? parts[5] : "*";

        String startIncluding = match.path("versionStartIncluding").asText("");
        String startExcluding = match.path("versionStartExcluding").asText("");
        String endIncluding = match.path("versionEndIncluding").asText("");
        String endExcluding = match.path("versionEndExcluding").asText("");

        boolean hasRange = notBlank(startIncluding)
                || notBlank(startExcluding)
                || notBlank(endIncluding)
                || notBlank(endExcluding);

        if (!hasRange && notBlank(cpeVersion)
                && !"*".equals(cpeVersion) && !"-".equals(cpeVersion)) {
            return compareVersions(dependencyVersion, cpeVersion) == 0;
        }
        if (notBlank(startIncluding)
                && compareVersions(dependencyVersion, startIncluding) < 0) {
            return false;
        }
        if (notBlank(startExcluding)
                && compareVersions(dependencyVersion, startExcluding) <= 0) {
            return false;
        }
        if (notBlank(endIncluding)
                && compareVersions(dependencyVersion, endIncluding) > 0) {
            return false;
        }
        if (notBlank(endExcluding)
                && compareVersions(dependencyVersion, endExcluding) >= 0) {
            return false;
        }
        return true;
    }

    private static int compareVersions(String first, String second) {
        return new ComparableVersion(first).compareTo(new ComparableVersion(second));
    }

    public Optional<RawVuln> fetchById(String cveId) throws InterruptedException {
        NvdResponse r = query(b -> b.queryParam("cveId", cveId));
        if (r == null || r.vulnerabilities() == null || r.vulnerabilities().isEmpty()) return Optional.empty();
        Cve cve = r.vulnerabilities().get(0).cve();
        return cve == null ? Optional.empty() : Optional.of(toRaw(cve));
    }

    private NvdResponse query(Consumer<UriBuilder> params) throws InterruptedException {
        RestClientException last = null;
        for (int attempt = 1; attempt <= 4; attempt++) {
            try {
                NvdResponse r = rest.get()
                        .uri(b -> {
                            params.accept(b);
                            return b.build();
                        })
                        .retrieve()
                        .body(NvdResponse.class);
                Thread.sleep(delayMs());
                return r;
            } catch (RestClientException e) {
                last = e;
                log.warn("NVD call failed (attempt {}): {}", attempt, e.getMessage());
                Thread.sleep(delayMs() * attempt * 3L + 2000);
            }
        }
        throw last;
    }

    private long delayMs() {
        return props.hasKey() ? 700 : 6500;
    }

    private static String fullCpe(String cpe) {
        int parts = cpe.split(":", -1).length;
        StringBuilder sb = new StringBuilder(cpe);
        for (int i = parts; i < 13; i++) sb.append(":*");
        return sb.toString();
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }

    private RawVuln toRaw(Cve c) {
        String desc = c.descriptions() == null ? "" : c.descriptions().stream()
                .filter((Desc d) -> "en".equals(d.lang()))
                .map((Desc d) -> d.value())
                .findFirst().orElse("");

        Double score = firstScore(c.metrics());
        String cweId = extractCwe(c.weaknesses());

        List<String> refs = c.references() == null ? List.of()
                : c.references().stream()
                .map((Ref r) -> r.url())
                .filter(u -> u != null)
                .limit(15)
                .toList();
        return new RawVuln(
                c.id(),
                cweId,
                RawVuln.shorten(desc, 140),
                desc,
                score,
                RawVuln.severityFromScore(score),
                parse(c.published()),
                parse(c.lastModified()),
                "NVD",
                refs,
                c.configurations() == null
                        ? null
                        : c.configurations().toString()
        );
    }

    private static Double firstScore(Metrics m) {
        if (m == null) return null;
        for (List<Metric> list : Arrays.asList(m.cvssMetricV40(), m.cvssMetricV31(), m.cvssMetricV30(), m.cvssMetricV2())) {
            if (list != null && !list.isEmpty() && list.get(0).cvssData() != null
                    && list.get(0).cvssData().baseScore() != null) {
                return list.get(0).cvssData().baseScore();
            }
        }
        return null;
    }

    private static Instant parse(String s) {
        if (s == null) return null;
        try {
            return LocalDateTime.parse(s).toInstant(ZoneOffset.UTC);
        } catch (Exception e) {
            return null;
        }
    }

    private static String extractCwe(List<Weakness> weaknesses) {
        if (weaknesses == null) return null;

        for (Weakness weakness : weaknesses) {
            if (weakness.description() == null) continue;

            for (Desc desc : weakness.description()) {
                if (desc.lang() != null
                        && desc.lang().equalsIgnoreCase("en")
                        && desc.value() != null
                        && desc.value().matches("CWE-[0-9]+")) {
                    return desc.value();
                }
            }
        }
        return null;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record NvdResponse(int resultsPerPage, int startIndex, int totalResults, List<Item> vulnerabilities) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Item(Cve cve) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Weakness(
            String source,
            String type,
            List<Desc> description
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Cve(
            String id,
            String published,
            String lastModified,
            List<Desc> descriptions,
            Metrics metrics,
            List<Ref> references,
            List<Weakness> weaknesses,
            JsonNode configurations
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Desc(String lang, String value) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Ref(String url) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Metrics(List<Metric> cvssMetricV40, List<Metric> cvssMetricV31,
                          List<Metric> cvssMetricV30, List<Metric> cvssMetricV2) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Metric(CvssData cvssData) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record CvssData(Double baseScore) {}
}
