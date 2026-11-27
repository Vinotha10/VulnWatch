
package CVE.com.example.Security.App.github;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class GitHubRepositoryService {

    private final RestClient restClient;

    private static final Pattern REPO_PATTERN =
            Pattern.compile("^https?://(?:www\\.)?github\\.com/([^/]+)/([^/]+)/?$");

    public GitHubRepositoryService() {
        this.restClient = RestClient.builder()
                .baseUrl("https://api.github.com")
                .defaultHeader(HttpHeaders.ACCEPT,
                        "application/vnd.github+json")
                .defaultHeader(HttpHeaders.USER_AGENT, "VulnWatch")
                .defaultHeader("X-GitHub-Api-Version", "2022-11-28")
                .build();
    }

    public Map<String, Object> scanRepository(String repositoryUrl) {

        Matcher matcher = REPO_PATTERN.matcher(repositoryUrl.trim());

        if (!matcher.matches()) {
            throw new IllegalArgumentException(
                    "Enter a valid public GitHub repository URL.");
        }

        String owner = matcher.group(1);
        String repo = matcher.group(2);

        try {
            Map<String, Object> repository = restClient.get()
                    .uri("/repos/{owner}/{repo}", owner, repo)
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});

            if (repository == null) {
                throw new IllegalStateException(
                        "GitHub returned an empty repository response.");
            }

            String defaultBranch =
                    String.valueOf(repository.get("default_branch"));

            Map<String, Object> treeResponse = restClient.get()
                    .uri(uriBuilder -> uriBuilder
                            .path("/repos/{owner}/{repo}/git/trees/{branch}")
                            .queryParam("recursive", "1")
                            .build(owner, repo, defaultBranch))
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});

            if (treeResponse == null) {
                throw new IllegalStateException(
                        "Unable to retrieve repository file tree.");
            }

            Object treeObject = treeResponse.get("tree");

            List<?> files = treeObject instanceof List<?> list
                    ? list
                    : List.of();

            return Map.of(
                    "repository", repository.get("full_name"),
                    "defaultBranch", defaultBranch,
                    "fileCount", files.size(),
                    "truncated", Boolean.TRUE.equals(
                            treeResponse.get("truncated")),
                    "files", files
            );

        } catch (RestClientException e) {
            throw new IllegalStateException(
                    "GitHub repository scan failed: " + e.getMessage(), e);
        }
    }
}
