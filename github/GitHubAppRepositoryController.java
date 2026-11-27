
package CVE.com.example.Security.App.github;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/github-app")
public class GitHubAppRepositoryController {

    private final GitHubAppRepositoryService repositoryService;

    public GitHubAppRepositoryController(
            GitHubAppRepositoryService repositoryService) {
        this.repositoryService = repositoryService;
    }

    @GetMapping("/repositories")
    public List<GitHubAppRepositoryService.GitHubRepositoryInfo>
    getRepositories() {

        return repositoryService.getInstalledRepositories();
    }
}
