
package CVE.com.example.Security.App.source;

import CVE.com.example.Security.App.config.VulnwatchProperties.PageConfig;
import CVE.com.example.Security.App.config.VulnwatchProperties.ProductConfig;
import CVE.com.example.Security.App.domain.Vulnerability;
import CVE.com.example.Security.App.domain.VulnerabilityRepository;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class PageSource implements VulnerabilitySource {

    private static final Logger log =
            LoggerFactory.getLogger(PageSource.class);

    private static final Pattern CVE =
            Pattern.compile("CVE-\\d{4}-\\d{4,7}");

    private final NvdSource nvd;
    private final VulnerabilityRepository vulns;

    public PageSource(
            NvdSource nvd,
            VulnerabilityRepository vulns) {
        this.nvd = nvd;
        this.vulns = vulns;
    }

    @Override
    public String name() {
        return "SCRAPE";
    }

    @Override
    public List<RawVuln> fetch(
            ProductConfig p, Instant since) throws Exception {

        List<RawVuln> out = new ArrayList<>();

        int newIds = 0;
        int missingScoreIds = 0;
        int enriched = 0;

        for (PageConfig page : p.pages()) {

            Set<String> ids = scrapeIds(page);

            for (String id : ids) {

                Optional<Vulnerability> existing =
                        vulns.findByCveIdAndProductName(id, p.name());

                if (existing.isPresent()) {

                    Vulnerability existingVuln = existing.get();

                    String existingName = existingVuln.getVulnerabilityName();

                    boolean hasCvss = existingVuln.getCvssScore() != null;

                    boolean hasName = existingName != null
                            && !existingName.isBlank()
                            && !existingName.startsWith("Unclassified");

                    if (hasCvss && hasName) {
                        continue;
                    }
                }

                if (existing.isEmpty()) {
                    newIds++;
                } else {
                    missingScoreIds++;
                }

                Optional<RawVuln> raw = nvd.fetchById(id);

                if (raw.isPresent()) {
                    out.add(raw.get().withSource("NVD"));

                    if (existing.isPresent()) {
                        enriched++;
                    }
                }
            }

            log.info(
                    "SCRAPE {}: {} CVE IDs found, {} new, {} missing CVSS, {} fetched ({})",
                    p.name(),
                    ids.size(),
                    newIds,
                    missingScoreIds,
                    enriched,
                    page.url()
            );
        }
        return out;
    }

    private Set<String> scrapeIds(PageConfig page) throws Exception {

        Document doc = Jsoup.connect(page.url())
                .userAgent("Mozilla/5.0 (VulnWatch demo project)")
                .timeout(20_000)
                .get();

        Pattern filter =
                (page.filterRegex() == null || page.filterRegex().isBlank())
                        ? null
                        : Pattern.compile(
                        page.filterRegex(),
                        Pattern.CASE_INSENSITIVE
                );

        Set<String> ids = new LinkedHashSet<>();

        for (Element el : doc.select("tr, li, p")) {

            String text = el.text();

            if (filter != null && !filter.matcher(text).find()) {
                continue;
            }

            Matcher matcher = CVE.matcher(text);

            while (matcher.find()) {
                ids.add(matcher.group());
            }
        }
        return ids;
    }
}
