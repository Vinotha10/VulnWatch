package CVE.com.example.Security.App.source;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class KevService {

    private static final Logger log = LoggerFactory.getLogger(KevService.class);
    private static final String URL =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    private final RestClient rest = RestClient.builder()
            .defaultHeader("User-Agent", "VulnWatch/1.0")
            .build();
    private volatile Set<String> ids = ConcurrentHashMap.newKeySet();

    public void refresh() {
        try {
            KevFeed feed = rest.get().uri(URL).retrieve().body(KevFeed.class);
            if (feed != null && feed.vulnerabilities() != null) {
                Set<String> fresh = new HashSet<>();
                for (KevEntry e : feed.vulnerabilities()) fresh.add(e.cveID());
                this.ids = fresh;
                log.info("KEV: loaded {} actively exploited CVEs", fresh.size());
            }
        } catch (Exception e) {
            log.warn("KEV refresh failed: {}", e.getMessage());
        }
    }

    public boolean contains(String cveId) {
        return ids.contains(cveId);
    }

    public Set<String> ids() {
        return ids;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record KevFeed(List<KevEntry> vulnerabilities) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record KevEntry(String cveID) {}
}
