
package CVE.com.example.Security.App.dynamic;

import CVE.com.example.Security.App.config.NvdProperties;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriBuilder;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
public class NvdDynamicSource {

    private static final String NVD_URL =
            "https://services.nvd.nist.gov/rest/json/cves/2.0";

    private final RestClient rest;

    public NvdDynamicSource(NvdProperties properties) {

        RestClient.Builder builder = RestClient.builder()
                .baseUrl(NVD_URL)
                .defaultHeader("User-Agent", "VulnWatch/1.0");

        if (properties.hasKey()) {
            builder.defaultHeader("apiKey", properties.apiKey());
        }

        this.rest = builder.build();
    }

    public List<Map<String, Object>> searchExactVersion(
            String product,
            String version) {

        String cpe = buildCpe(product, version);

        List<Map<String, Object>> findings = new ArrayList<>();

        int startIndex = 0;
        int totalResults = Integer.MAX_VALUE;

        while (startIndex < totalResults) {

            final int pageStart = startIndex;

            JsonNode response = rest.get()
                    .uri(builder -> buildUri(builder, cpe, pageStart))
                    .retrieve()
                    .body(JsonNode.class);

            if (response == null) {
                throw new IllegalStateException(
                        "NVD returned an empty response.");
            }

            totalResults = response.path("totalResults").asInt(0);

            JsonNode vulnerabilities =
                    response.path("vulnerabilities");

            if (!vulnerabilities.isArray()
                    || vulnerabilities.isEmpty()) {
                break;
            }

            for (JsonNode item : vulnerabilities) {

                JsonNode cve = item.path("cve");

                if (cve.isMissingNode()) {
                    continue;
                }

                findings.add(toFinding(cve));
            }

            startIndex += vulnerabilities.size();

            if (startIndex >= totalResults) {
                break;
            }
        }

        return findings;
    }

    private java.net.URI buildUri(
            UriBuilder builder,
            String cpe,
            int startIndex) {

        return builder
                .queryParam("virtualMatchString", cpe)
                .queryParam("resultsPerPage", 2000)
                .queryParam("startIndex", startIndex)
                .build();
    }

    private String buildCpe(String product, String version) {

        String vendor;
        String productName;

        switch (product.toLowerCase()) {

            case "tomcat" -> {
                vendor = "apache";
                productName = "tomcat";
            }

            case "postgresql" -> {
                vendor = "postgresql";
                productName = "postgresql";
            }

            default -> throw new IllegalArgumentException(
                    "Unsupported product: " + product);
        }

        return "cpe:2.3:a:"
                + vendor + ":"
                + productName + ":"
                + "*"
                + ":*:*:*:*:*:*:*";
    }

    private Map<String, Object> toFinding(JsonNode cve) {

        Map<String, Object> finding = new LinkedHashMap<>();

        String cveId = cve.path("id").asString("");

        String description = "";

        JsonNode descriptions = cve.path("descriptions");

        if (descriptions.isArray()) {
            for (JsonNode desc : descriptions) {
                if ("en".equalsIgnoreCase(
                        desc.path("lang").asString(""))) {

                    description = desc.path("value").asString("");
                    break;
                }
            }
        }

        Double score = null;
        String severity = "UNKNOWN";

        JsonNode metrics = cve.path("metrics");

        String[] metricNames = {
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2"
        };

        for (String metricName : metricNames) {

            JsonNode metricList = metrics.path(metricName);

            if (!metricList.isArray() || metricList.isEmpty()) {
                continue;
            }

            JsonNode data = metricList.get(0).path("cvssData");

            if (data.hasNonNull("baseScore")) {
                score = data.path("baseScore").asDouble();
                severity = severityFromScore(score);
                break;
            }
        }

        List<String> references = new ArrayList<>();

        JsonNode refs = cve.path("references");

        if (refs.isArray()) {
            for (JsonNode ref : refs) {

                String url = ref.path("url").asString("");

                if (!url.isBlank() && references.size() < 15) {
                    references.add(url);
                }
            }
        }

        finding.put("cveId", cveId);
        finding.put("description", description);
        finding.put("cvssScore", score);
        finding.put("severity", severity);
        finding.put("published", cve.path("published").asString(""));
        finding.put("lastModified", cve.path("lastModified").asString(""));
        finding.put("references", references);
        finding.put("source", "NVD");
        finding.put("kevStatus", "NOT_CHECKED");
        // Keep the raw NVD configuration for version assessment.
        finding.put("configurations", cve.path("configurations"));

        return finding;
    }

    private String severityFromScore(Double score) {

        if (score == null) return "UNKNOWN";
        if (score >= 9.0) return "CRITICAL";
        if (score >= 7.0) return "HIGH";
        if (score >= 4.0) return "MEDIUM";
        if (score > 0.0) return "LOW";

        return "NONE";
    }
}
