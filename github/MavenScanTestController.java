package CVE.com.example.Security.App.github;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/github-app")
public class MavenScanTestController {

    private final GitHubAppContentService contentService;

    private final MavenEffectiveModelService effectiveModelService;

    public MavenScanTestController(
            GitHubAppContentService contentService,
            MavenEffectiveModelService effectiveModelService) {
        this.contentService = contentService;
        this.effectiveModelService = effectiveModelService;
    }

    @GetMapping("/test-maven")
    public List<MavenDependency> testMavenDependencies() {

        String pomXml = contentService.getFileContent(
                "Vinotha10/java-project",
                "Expense-Tracker/pom.xml"
        );
        return effectiveModelService.resolveDependencies(pomXml);
    }
}
