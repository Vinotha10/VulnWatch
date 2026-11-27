package CVE.com.example.Security.App.github;

import CVE.com.example.Security.App.source.OsvSource;
import CVE.com.example.Security.App.source.RawVuln;
import CVE.com.example.Security.App.source.NvdSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class MavenRepositoryScannerService {

    private static final Logger log =
            LoggerFactory.getLogger(MavenRepositoryScannerService.class);

    private final GitHubAppContentService contentService;
    private final MavenEffectiveModelService effectiveModelService;
    private final OsvSource osvSource;
    private final NvdSource nvdSource;

    public MavenRepositoryScannerService(
            GitHubAppContentService contentService,
            MavenEffectiveModelService effectiveModelService,
            OsvSource osvSource,
            NvdSource nvdSource) {

        this.contentService = contentService;
        this.effectiveModelService = effectiveModelService;
        this.osvSource = osvSource;
        this.nvdSource = nvdSource;
    }

    public MavenScanResult scanRepository(
            String repositoryFullName,
            String pomPath) {

        String pomXml = contentService.getFileContent(
                repositoryFullName,
                pomPath);

        List<MavenDependency> dependencies =
                effectiveModelService.resolveDependencies(pomXml);

        List<DependencyScanResult> results = new ArrayList<>();

        int scanned = 0;
        int unresolved = 0;

        for (MavenDependency dependency : dependencies) {
            String version = dependency.version();

            if (version == null
                    || version.isBlank()
                    || version.contains("${")
                    || version.equalsIgnoreCase("RELEASE")
                    || version.equalsIgnoreCase("LATEST")) {

                unresolved++;

                results.add(new DependencyScanResult(
                        dependency.groupId(),
                        dependency.artifactId(),
                        version,
                        dependency.scope(),
                        "UNRESOLVED_VERSION",
                        List.of()));

                continue;
            }

            List<RawVuln> confirmedVulnerabilities = new ArrayList<>();
            List<RawVuln> candidateVulnerabilities = new ArrayList<>();
            List<String> sourceErrors = new ArrayList<>();

            try {
                List<RawVuln> osvResults =
                        osvSource.fetchMavenDependency(
                                dependency.groupId(),
                                dependency.artifactId(),
                                version);

                if (osvResults != null) {
                    confirmedVulnerabilities.addAll(osvResults);
                }
            } catch (Exception e) {
                String error = "OSV: " + conciseError(e);
                sourceErrors.add(error);
                log.warn("{} for {}:{}:{}",
                        error,
                        dependency.groupId(),
                        dependency.artifactId(),
                        version);
            }

            try {
                List<NvdSource.NvdMavenFinding> nvdResults =
                        nvdSource.fetchMavenDependencyWithApplicability(
                                dependency.groupId(),
                                dependency.artifactId(),
                                version);

                if (nvdResults != null) {
                    for (NvdSource.NvdMavenFinding finding : nvdResults) {
                        if (finding == null || finding.vulnerability() == null) {
                            continue;
                        }

                        if ("CONFIRMED_AFFECTED".equals(finding.applicability())) {
                            confirmedVulnerabilities.add(finding.vulnerability());
                        } else {
                            candidateVulnerabilities.add(finding.vulnerability());
                        }
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(
                        "NVD Maven scan was interrupted", e);
            } catch (Exception e) {
                String error = "NVD: " + conciseError(e);
                sourceErrors.add(error);
                log.warn("{} for {}:{}:{}",
                        error,
                        dependency.groupId(),
                        dependency.artifactId(),
                        version);
            }

            Map<String, RawVuln> uniqueConfirmed = new LinkedHashMap<>();
            for (RawVuln vulnerability : confirmedVulnerabilities) {
                if (vulnerability != null && vulnerability.cveId() != null) {
                    uniqueConfirmed.putIfAbsent(
                            vulnerability.cveId(), vulnerability);
                }
            }

            Map<String, RawVuln> uniqueCandidates = new LinkedHashMap<>();
            for (RawVuln vulnerability : candidateVulnerabilities) {
                if (vulnerability != null
                        && vulnerability.cveId() != null
                        && !uniqueConfirmed.containsKey(vulnerability.cveId())) {
                    uniqueCandidates.putIfAbsent(
                            vulnerability.cveId(), vulnerability);
                }
            }

            List<RawVuln> allFindings = new ArrayList<>();
            allFindings.addAll(uniqueConfirmed.values());
            allFindings.addAll(uniqueCandidates.values());

            boolean hasConfirmed = !uniqueConfirmed.isEmpty();
            boolean hasCandidates = !uniqueCandidates.isEmpty();
            boolean hasSourceErrors = !sourceErrors.isEmpty();

            String status;
            if (hasConfirmed) {
                status = hasSourceErrors
                        ? "VULNERABLE_SOURCE_ERROR"
                        : "VULNERABLE";
            } else if (hasCandidates) {
                status = hasSourceErrors
                        ? "CANDIDATE_SOURCE_ERROR"
                        : "CANDIDATE_UNVERIFIED";
            } else if (hasSourceErrors) {
                status = "SOURCE_ERROR";
            } else {
                status = "NO_MATCH_FOUND";
            }

            scanned++;

            results.add(new DependencyScanResult(
                    dependency.groupId(),
                    dependency.artifactId(),
                    version,
                    dependency.scope(),
                    status,
                    allFindings));
        }

        int vulnerable = (int) results.stream()
                .filter(r -> "VULNERABLE".equals(r.status())
                        || "VULNERABLE_SOURCE_ERROR".equals(r.status()))
                .count();

        return new MavenScanResult(
                repositoryFullName,
                pomPath,
                dependencies.size(),
                scanned,
                unresolved,
                vulnerable,
                results);
    }

    private static String conciseError(Exception e) {
        String message = e.getMessage();
        if (message == null || message.isBlank()) {
            return e.getClass().getSimpleName();
        }
        return message.length() > 250
                ? message.substring(0, 250)
                : message;
    }

    public record MavenScanResult(
            String repository,
            String pomPath,
            int totalDependencies,
            int scannedDependencies,
            int unresolvedDependencies,
            int vulnerableDependencies,
            List<DependencyScanResult> dependencies) {
    }

    public record DependencyScanResult(
            String groupId,
            String artifactId,
            String version,
            String scope,
            String status,
            List<RawVuln> vulnerabilities) {
    }
}
