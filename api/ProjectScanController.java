package CVE.com.example.Security.App.api;

import CVE.com.example.Security.App.dynamic.DynamicVulnerabilityService;
import CVE.com.example.Security.App.github.GitHubRepositoryService;
import CVE.com.example.Security.App.github.ProjectVersionDetector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestClientResponseException;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api/project-scan")
public class ProjectScanController {

    private final GitHubRepositoryService githubRepositoryService;
    private final ProjectVersionDetector versionDetector;
    private final DynamicVulnerabilityService dynamicVulnerabilityService;
    
    private static final Logger log =
            LoggerFactory.getLogger(ProjectScanController.class);

    private final AtomicReference<Map<String, Object>> latestLocalDetection =
            new AtomicReference<>();

    private static final Pattern REPO_PATTERN =
            Pattern.compile("^https?://(?:www\\.)?github\\.com/([^/]+)/([^/]+)/?$");

    public ProjectScanController(
            GitHubRepositoryService githubRepositoryService,
            ProjectVersionDetector versionDetector,
            DynamicVulnerabilityService dynamicVulnerabilityService) {

        this.githubRepositoryService = githubRepositoryService;
        this.versionDetector = versionDetector;
        this.dynamicVulnerabilityService = dynamicVulnerabilityService;

    }

    public record RepositoryScanRequest(String repositoryUrl) {}

    public record LocalDetectionRequest(
            String projectName,
            Map<String, List<String>> detectedVersions
    ) {}

    @PostMapping("/repository")
    public ResponseEntity<?> scanRepository(
            @RequestBody RepositoryScanRequest request) {

        if (request.repositoryUrl() == null
                || request.repositoryUrl().isBlank()) {

            return ResponseEntity.badRequest()
                    .body(Map.of("error",
                            "GitHub repository URL is required."));
        }

        try {
            Matcher matcher =
                    REPO_PATTERN.matcher(request.repositoryUrl().trim());

            if (!matcher.matches()) {
                return ResponseEntity.badRequest()
                        .body(Map.of("error",
                                "Enter a valid public GitHub repository URL."));
            }

            String owner = matcher.group(1);
            String repo = matcher.group(2);

            Map<String, Object> result =
                    githubRepositoryService.scanRepository(
                            request.repositoryUrl());

            List<?> files = (List<?>) result.get("files");

            Map<String, Object> detection =
                    versionDetector.detect(owner, repo, files);

            Map<String, Object> response = new LinkedHashMap<>();

            response.put("repository", result.get("repository"));
            response.put("defaultBranch", result.get("defaultBranch"));
            response.put("fileCount", result.get("fileCount"));
            response.put("truncated", result.get("truncated"));
            response.put("versionDetection", detection);

            return ResponseEntity.ok(response);

        } catch (IllegalArgumentException e) {

            return ResponseEntity.badRequest()
                    .body(Map.of("error", e.getMessage()));

        } catch (IllegalStateException e) {

            return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                    .body(Map.of("error", e.getMessage()));
        }
    }

    public record DynamicScanRequest(
            String product,
            String version
    ) {}

    @PostMapping("/vulnerabilities")
    public ResponseEntity<?> scanVulnerabilities(
            @RequestBody DynamicScanRequest request) {

        try {
            Map<String, Object> result =
                    dynamicVulnerabilityService.scan(
                            request.product(),
                            request.version());

            return ResponseEntity.ok(result);

        } catch (IllegalArgumentException e) {

            return ResponseEntity.badRequest()
                    .body(Map.of("error", e.getMessage()));

        } catch (RestClientResponseException e) {

            log.error("NVD HTTP error. Status: {}, Response: {}",
                    e.getStatusCode(),
                    e.getResponseBodyAsString(),
                    e);

            return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                    .body(Map.of(
                            "error", "NVD API request failed",
                            "nvdStatus", e.getStatusCode().toString()
                    ));

        } catch (Exception e) {

            log.error("Project vulnerability scan failed", e);

            return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                    .body(Map.of(
                            "error", "Dynamic vulnerability search failed"
                    ));
        }
    }

    @PostMapping("/local-detection")
    public ResponseEntity<?> receiveLocalDetection(
            @RequestBody LocalDetectionRequest request) {

        if (request.projectName() == null
                || request.projectName().isBlank()) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Project name is required."));
        }

        if (request.detectedVersions() == null
                || request.detectedVersions().isEmpty()) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Detected versions are required."));
        }

        Map<String, Object> detection = new LinkedHashMap<>();

        detection.put("projectName", request.projectName());
        detection.put("detectedVersions", request.detectedVersions());
        detection.put("source", "VS_CODE_EXTENSION");
        detection.put("detectedAt", Instant.now().toString());

        latestLocalDetection.set(detection);

        log.info("Local project detection received: {}",
                request.projectName());

        return ResponseEntity.ok(detection);
    }

    @GetMapping("/local-detection")
    public ResponseEntity<?> getLatestLocalDetection() {

        Map<String, Object> detection = latestLocalDetection.get();

        if (detection == null) {
            return ResponseEntity.noContent().build();
        }

        return ResponseEntity.ok(detection);
    }

}
