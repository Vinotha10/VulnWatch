package CVE.com.example.Security.App.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

@ConfigurationProperties(prefix = "vulnwatch")
public record VulnwatchProperties(List<ProductConfig> products) {

    public VulnwatchProperties {
        products = products == null ? List.of() : products;
    }

    public record ProductConfig(
            String name,
            String cpe,
            String keyword,
            String versionStart,
            String versionEnd,
            List<String> osvPackages,
            List<PageConfig> pages,
            String researchQuery,
            String id,
            String displayVersion) {
        public ProductConfig {
            osvPackages = osvPackages == null ? List.of() : osvPackages;
            pages = pages == null ? List.of() : pages;
        }
    }

    public record PageConfig(String url, String filterRegex) {}


}
