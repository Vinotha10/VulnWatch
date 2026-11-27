package CVE.com.example.Security.App.github;

import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;

@RestController
@RequestMapping("/api/github-app/monitoring/repositories")
public class RepositoryScanController {

    private final RepositoryScanExecutionService scanExecutionService;
    private final RepositoryScanRepository scanRepository;
    private final RepositoryDependencyScanRepository dependencyScanRepository;

    public RepositoryScanController(
            RepositoryScanExecutionService scanExecutionService,
            RepositoryScanRepository scanRepository,
            RepositoryDependencyScanRepository dependencyScanRepository) {

        this.scanExecutionService = scanExecutionService;
        this.scanRepository = scanRepository;
        this.dependencyScanRepository = dependencyScanRepository;
    }

    @PostMapping("/{repositoryId}/scan")
    public MavenRepositoryScannerService.MavenScanResult scanRepository(
            @PathVariable Long repositoryId,
            @RequestParam String pomPath) {

        return scanExecutionService.scan(repositoryId, pomPath);
    }

    @GetMapping("/{repositoryId}/scans")
    public List<ScanHistoryResponse> getScanHistory(
            @PathVariable Long repositoryId) {

        return scanRepository
                .findByRepositoryIdOrderByStartedAtDesc(repositoryId)
                .stream()
                .map(scan -> new ScanHistoryResponse(
                        scan.getId(),
                        scan.getStartedAt(),
                        scan.getFinishedAt(),
                        scan.getStatus(),
                        scan.getTotalDependencies(),
                        scan.getScannedDependencies(),
                        scan.getUnresolvedDependencies(),
                        scan.getVulnerableDependencies(),
                        scan.getErrorMessage()
                ))
                .toList();
    }

    public record ScanHistoryResponse(
            Long id,
            Instant startedAt,
            Instant finishedAt,
            String status,
            int totalDependencies,
            int scannedDependencies,
            int unresolvedDependencies,
            int vulnerableDependencies,
            String errorMessage
    ) {}

    @GetMapping("/scans/{scanId}/dependencies")
    public List<DependencyResultResponse> getDependencyResults(
            @PathVariable Long scanId) {

        return dependencyScanRepository
                .findByRepositoryScan_IdOrderByIdAsc(scanId)
                .stream()
                .map(dependency -> new DependencyResultResponse(
                        dependency.getId(),
                        dependency.getGroupId(),
                        dependency.getArtifactId(),
                        dependency.getVersion(),
                        dependency.getScope(),
                        dependency.getStatus(),
                        dependency.getVulnerabilityCount(),
                        dependency.getVulnerabilitiesJson()
                ))
                .toList();
    }

    public record DependencyResultResponse(
            Long id,
            String groupId,
            String artifactId,
            String version,
            String scope,
            String status,
            int vulnerabilityCount,
            String vulnerabilitiesJson
    ) {}
}
