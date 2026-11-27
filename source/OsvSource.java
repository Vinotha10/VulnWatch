package CVE.com.example.Security.App.source;

import CVE.com.example.Security.App.config.VulnwatchProperties.ProductConfig;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Component
public class OsvSource implements VulnerabilitySource {

    private static final Logger log = LoggerFactory.getLogger(OsvSource.class);
    private final RestClient rest = RestClient.builder()
            .baseUrl("https://api.osv.dev")
            .defaultHeader("User-Agent", "VulnWatch/1.0")
            .build();

    @Override
    public String name() {
        return "OSV";
    }

    @Override
    public List<RawVuln> fetch(ProductConfig p, Instant since) {
        List<RawVuln> out = new ArrayList<>();
        for (String spec : p.osvPackages()) {
            int i = spec.indexOf(':');
            if (i < 0) continue;
            String ecosystem = spec.substring(0, i);
            String pkg = spec.substring(i + 1);

            OsvResponse resp = rest.post()
                    .uri("/v1/query")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("package", Map.of("name", pkg, "ecosystem", ecosystem)))
                    .retrieve()
                    .body(OsvResponse.class);
            if (resp == null || resp.vulns() == null) continue;

            for (OsvVuln v : resp.vulns()) {
                Instant modified = parse(v.modified());
                if (since != null && modified != null && modified.isBefore(since)) continue;

                String cveId = v.id();
                if (v.aliases() != null) {
                    for (String alias : v.aliases()) {
                        if (alias.startsWith("CVE-")) {
                            cveId = alias;
                            break;
                        }
                    }
                }
                String details = v.details() != null ? v.details() : (v.summary() != null ? v.summary() : "");
                String title = v.summary() != null ? v.summary() : RawVuln.shorten(details, 140);
                List<String> refs = v.references() == null ? List.of()
                        : v.references().stream().map(OsvRef::url).filter(u -> u != null).limit(15).toList();
                out.add(new RawVuln(
                        cveId,
                        null,
                        title,
                        details,
                        null,
                        mapSeverity(v),
                        parse(v.published()),
                        modified,
                        "OSV",
                        refs
                ));
            }
        }
        log.info("OSV: {} entries for {}", out.size(), p.name());
        return out;
    }

    public List<RawVuln> fetchMavenDependency(
            String groupId,
            String artifactId,
            String version) {

        if (groupId == null || artifactId == null ||
                version == null || version.isBlank() ||
                version.equalsIgnoreCase("RELEASE") ||
                version.equalsIgnoreCase("LATEST")) {
            return List.of();
        }

        String packageName = groupId + ":" + artifactId;

        OsvResponse response = rest.post()
                .uri("/v1/query")
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of(
                        "package", Map.of(
                                "name", packageName,
                                "ecosystem", "Maven"
                        ),
                        "version", version
                ))
                .retrieve()
                .body(OsvResponse.class);

        if (response == null || response.vulns() == null) {
            return List.of();
        }

        List<RawVuln> results = new ArrayList<>();

        for (OsvVuln vulnerability : response.vulns()) {

            String cveId = vulnerability.id();

            if (vulnerability.aliases() != null) {
                for (String alias : vulnerability.aliases()) {
                    if (alias.startsWith("CVE-")) {
                        cveId = alias;
                        break;
                    }
                }
            }

            String description = vulnerability.details() != null
                    ? vulnerability.details()
                    : vulnerability.summary() != null
                    ? vulnerability.summary()
                    : "";

            String title = vulnerability.summary() != null
                    ? vulnerability.summary()
                    : RawVuln.shorten(description, 140);

            List<String> references =
                    vulnerability.references() == null
                            ? List.of()
                            : vulnerability.references().stream()
                            .map(OsvRef::url)
                            .filter(url -> url != null)
                            .limit(15)
                            .toList();

            results.add(new RawVuln(
                    cveId,
                    null,
                    title,
                    description,
                    null,
                    mapSeverity(vulnerability),
                    parse(vulnerability.published()),
                    parse(vulnerability.modified()),
                    "OSV",
                    references
            ));
        }

        log.info("OSV Maven: {} vulnerabilities for {}:{}:{}",
                results.size(), groupId, artifactId, version);
        return results;
    }


    private static String mapSeverity(OsvVuln v) {
        if (v.database_specific() == null || v.database_specific().severity() == null) return "UNKNOWN";
        String s = v.database_specific().severity().toUpperCase();
        return s.equals("MODERATE") ? "MEDIUM" : s;
    }

    private static Instant parse(String s) {
        try {
            return s == null ? null : Instant.parse(s);
        } catch (Exception e) {
            return null;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record OsvResponse(List<OsvVuln> vulns) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record OsvVuln(String id, String summary, String details, List<String> aliases,
                          String published, String modified, DbSpecific database_specific,
                          List<OsvRef> references) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record DbSpecific(String severity) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record OsvRef(String url) {}
}
