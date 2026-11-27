
package CVE.com.example.Security.App.github;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

@Service
public class GitHubAppContentService {

    private final GitHubAppTokenService tokenService;
    private final RestClient restClient;

    public GitHubAppContentService(
            GitHubAppTokenService tokenService) {

        this.tokenService = tokenService;

        this.restClient = RestClient.builder()
                .baseUrl("https://api.github.com")
                .defaultHeader(HttpHeaders.ACCEPT,
                        "application/vnd.github+json")
                .defaultHeader(HttpHeaders.USER_AGENT, "VulnWatch")
                .defaultHeader("X-GitHub-Api-Version", "2022-11-28")
                .build();
    }

    public String getFileContent(
            String repositoryFullName,
            String filePath) {

        String[] parts = repositoryFullName.split("/", -1);

        if (parts.length != 2 ||
                parts[0].isBlank() ||
                parts[1].isBlank() ||
                filePath == null ||
                filePath.isBlank() ||
                filePath.contains("..")) {

            throw new IllegalArgumentException(
                    "Invalid repository name or file path.");
        }

        String token = tokenService.generateInstallationToken();

        GitHubFileResponse response = restClient.get()
                .uri("/repos/{owner}/{repo}/contents/{path}",
                        parts[0], parts[1], filePath)
                .header(HttpHeaders.AUTHORIZATION,
                        "Bearer " + token)
                .retrieve()
                .body(new ParameterizedTypeReference<>() {});

        if (response == null ||
                response.content() == null ||
                !"base64".equalsIgnoreCase(response.encoding())) {

            throw new IllegalStateException(
                    "GitHub did not return a Base64 file response.");
        }

        byte[] decoded = Base64.getMimeDecoder()
                .decode(response.content());

        return new String(decoded, StandardCharsets.UTF_8);
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private record GitHubFileResponse(
            String name,
            String path,
            String encoding,
            String content,
            Map<String, Object> _links) {
    }
}
