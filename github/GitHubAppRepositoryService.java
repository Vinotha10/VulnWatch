
package CVE.com.example.Security.App.github;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.ArrayList;
import java.util.List;

@Service
public class GitHubAppRepositoryService {

    private final GitHubAppTokenService tokenService;
    private final RestClient restClient;

    public GitHubAppRepositoryService(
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

    public List<GitHubRepositoryInfo> getInstalledRepositories() {

        String token = tokenService.generateInstallationToken();

        List<GitHubRepositoryInfo> allRepositories =
                new ArrayList<>();

        int page = 1;

        while (true) {

            InstallationRepositoriesResponse response =
                    restClient.get()
                            .uri("/installation/repositories?per_page=100&page={page}",
                                    page)
                            .header(HttpHeaders.AUTHORIZATION,
                                    "Bearer " + token)
                            .retrieve()
                            .body(new ParameterizedTypeReference<>() {});

            if (response == null ||
                    response.repositories() == null ||
                    response.repositories().isEmpty()) {
                break;
            }

            allRepositories.addAll(response.repositories());

            if (response.repositories().size() < 100) {
                break;
            }

            page++;
        }

        return allRepositories;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record InstallationRepositoriesResponse(
            List<GitHubRepositoryInfo> repositories) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record GitHubRepositoryInfo(
            long id,
            String name,

            @JsonProperty("full_name")
            String fullName,

            @JsonProperty("html_url")
            String htmlUrl,

            @JsonProperty("private")
            boolean privateRepository,

            @JsonProperty("default_branch")
            String defaultBranch) {
    }
}
