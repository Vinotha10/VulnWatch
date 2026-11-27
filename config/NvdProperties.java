package CVE.com.example.Security.App.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "nvd")
public record NvdProperties(String apiKey, String baseUrl) {
    public boolean hasKey() {
        return apiKey != null && !apiKey.isBlank();
    }
}
