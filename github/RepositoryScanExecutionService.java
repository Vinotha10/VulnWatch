package CVE.com.example.Security.App.github;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import CVE.com.example.Security.App.source.RawVuln;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class RepositoryScanExecutionService {

    private static final Logger log =
            LoggerFactory.getLogger(RepositoryScanExecutionService.class);
    private final MonitoredRepositoryRepository repositoryRepository;
    private final RepositoryScanRepository scanRepository;
    private final RepositoryDependencyScanRepository dependencyScanRepository;
    private final MavenRepositoryScannerService scannerService;
    private final EmailService emailService;
    private final ObjectMapper objectMapper =
            new ObjectMapper().findAndRegisterModules();
    private final long scanIntervalMs;

    public RepositoryScanExecutionService(
            MonitoredRepositoryRepository repositoryRepository,
            RepositoryScanRepository scanRepository,
            RepositoryDependencyScanRepository dependencyScanRepository,
            MavenRepositoryScannerService scannerService,
            EmailService emailService,
            @Value("${app.monitoring.scan-interval-ms:86400000}") long scanIntervalMs) {

        this.repositoryRepository = repositoryRepository;
        this.scanRepository = scanRepository;
        this.dependencyScanRepository = dependencyScanRepository;
        this.scannerService = scannerService;
        this.emailService = emailService;
        this.scanIntervalMs = scanIntervalMs;
    }

    @Transactional(noRollbackFor = ScanExecutionException.class)
    public MavenRepositoryScannerService.MavenScanResult scan(
            Long repositoryId, String pomPath) {

        MonitoredRepository repository =
                repositoryRepository.findById(repositoryId)
                        .orElseThrow(() -> new IllegalArgumentException(
                                "Monitored repository not found: " + repositoryId));

        String normalizedPomPath = normalizePomPath(pomPath);
        repository.setPomPath(normalizedPomPath);

        List<RepositoryScan> history =
                scanRepository.findByRepositoryIdOrderByStartedAtDesc(repositoryId);

        boolean initialReportAlreadySent = history.stream()
                .anyMatch(RepositoryScan::isReportEmailSent);

        Set<String> previouslyReportedCves = new LinkedHashSet<>();
        for (RepositoryScan previous : history) {
            if (previous.isReportEmailSent() && "SUCCESS".equals(previous.getStatus())) {
                previouslyReportedCves.addAll(collectCveIds(previous.getId()));
            }
        }

        RepositoryScan scan = new RepositoryScan();
        scan.setRepository(repository);
        scan.setStartedAt(Instant.now());
        scan.setStatus("RUNNING");
        scan.setReportEmailSent(false);
        scanRepository.save(scan);

        try {
            MavenRepositoryScannerService.MavenScanResult result =
                    scannerService.scanRepository(repository.getFullName(), normalizedPomPath);

            for (MavenRepositoryScannerService.DependencyScanResult dependency
                    : result.dependencies()) {
                RepositoryDependencyScan dependencyScan =
                        new RepositoryDependencyScan();

                dependencyScan.setRepositoryScan(scan);
                dependencyScan.setGroupId(dependency.groupId());
                dependencyScan.setArtifactId(dependency.artifactId());
                dependencyScan.setVersion(dependency.version());
                dependencyScan.setScope(dependency.scope());
                dependencyScan.setStatus(dependency.status());
                dependencyScan.setVulnerabilityCount(
                        dependency.vulnerabilities() == null
                                ? 0 : dependency.vulnerabilities().size());
                dependencyScan.setVulnerabilitiesJson(
                        objectMapper.writeValueAsString(dependency.vulnerabilities()));

                dependencyScanRepository.save(dependencyScan);
            }

            Instant finishedAt = Instant.now();
            scan.setFinishedAt(finishedAt);
            scan.setStatus("SUCCESS");
            scan.setTotalDependencies(result.totalDependencies());
            scan.setScannedDependencies(result.scannedDependencies());
            scan.setUnresolvedDependencies(result.unresolvedDependencies());
            scan.setVulnerableDependencies(result.vulnerableDependencies());

            repository.setLastScanAt(finishedAt);
            repository.setNextScanAt(finishedAt.plusMillis(scanIntervalMs));
            repositoryRepository.save(repository);
            scanRepository.save(scan);

            Map<String, List<ReportFinding>> currentFindings =
                    findingsFromResult(result);

            if (repository.getAlertEmail() != null
                    && !repository.getAlertEmail().isBlank()) {

                boolean initialReport = !initialReportAlreadySent;
                Map<String, List<ReportFinding>> findingsForEmail =
                        new LinkedHashMap<>();

                if (initialReport) {
                    findingsForEmail.putAll(currentFindings);
                } else {
                    currentFindings.forEach((cveId, findings) -> {
                        if (!previouslyReportedCves.contains(cveId)) {
                            findingsForEmail.put(cveId, findings);
                        }
                    });
                }

                if (initialReport || !findingsForEmail.isEmpty()) {
                    String subject = initialReport
                            ? "VulnWatch - Initial scan report: " + repository.getFullName()
                            : "VulnWatch - New vulnerabilities detected: " + repository.getFullName();

                    String body = buildReport(
                            repository.getFullName(),
                            result,
                            findingsForEmail,
                            initialReport);

                    sendReportAfterCommit(
                            scan,
                            repository.getAlertEmail(),
                            subject,
                            body);
                }
            }
            return result;

        } catch (Exception exception) {
            Instant failedAt = Instant.now();
            scan.setFinishedAt(failedAt);
            scan.setStatus("FAILED");
            scan.setErrorMessage(exception.getMessage());

            repository.setLastScanAt(failedAt);
            repository.setNextScanAt(failedAt.plusMillis(scanIntervalMs));
            repositoryRepository.save(repository);
            scanRepository.save(scan);

            throw new ScanExecutionException(
                    "Repository scan failed: " + exception.getMessage(), exception);
        }
    }

    private void sendReportAfterCommit(
            RepositoryScan scan,
            String recipient,
            String subject,
            String body) {

        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            log.warn("Cannot defer scan email until commit; scan id={}", scan.getId());
            return;
        }

        TransactionSynchronizationManager.registerSynchronization(
                new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        try {
                            emailService.sendEmail(recipient, subject, body);
                            scan.setReportEmailSent(true);
                            scanRepository.save(scan);
                            log.info("VulnWatch scan report sent for scan {} to {}",
                                    scan.getId(), recipient);
                        } catch (MailException mailException) {
                            log.error("Scan report email failed for scan {}",
                                    scan.getId(), mailException);
                        } catch (Exception exception) {
                            log.error("Could not mark scan report email as sent for scan {}",
                                    scan.getId(), exception);
                        }
                    }
                });
    }

    private Set<String> collectCveIds(Long scanId) {
        Set<String> cveIds = new LinkedHashSet<>();
        for (RepositoryDependencyScan dependency
                : dependencyScanRepository.findByRepositoryScan_Id(scanId)) {
            JsonNode json = parseJson(dependency.getVulnerabilitiesJson());
            if (json.isArray()) {
                for (JsonNode item : json) {
                    String cveId = item.path("cveId").asText(null);
                    if (cveId != null && !cveId.isBlank()) {
                        cveIds.add(cveId);
                    }
                }
            }
        }
        return cveIds;
    }

    private Map<String, List<ReportFinding>> findingsFromResult(
            MavenRepositoryScannerService.MavenScanResult result) {

        Map<String, List<ReportFinding>> findings = new LinkedHashMap<>();

        for (MavenRepositoryScannerService.DependencyScanResult dependency
                : result.dependencies()) {
            if (dependency.vulnerabilities() == null) {
                continue;
            }

            String coordinate = dependency.groupId() + ":"
                    + dependency.artifactId() + ":"
                    + (dependency.version() == null ? "unknown" : dependency.version());

            for (RawVuln vulnerability : dependency.vulnerabilities()) {
                if (vulnerability.cveId() == null || vulnerability.cveId().isBlank()) {
                    continue;
                }

                ReportFinding finding = new ReportFinding(
                        vulnerability.cveId(),
                        vulnerability.title(),
                        vulnerability.severity(),
                        vulnerability.cvss(),
                        vulnerability.description(),
                        coordinate,
                        dependency.status(),
                        vulnerability.refs() == null ? List.of() : vulnerability.refs());

                List<ReportFinding> list =
                        findings.computeIfAbsent(vulnerability.cveId(),
                                ignored -> new ArrayList<>());

                if (list.stream().noneMatch(existing ->
                        existing.dependency().equals(finding.dependency()))) {
                    list.add(finding);
                }
            }
        }
        return findings;
    }

    private JsonNode parseJson(String json) {
        if (json == null || json.isBlank()) {
            return objectMapper.createArrayNode();
        }
        try {
            return objectMapper.readTree(json);
        } catch (Exception exception) {
            log.warn("Could not parse stored vulnerability JSON", exception);
            return objectMapper.createArrayNode();
        }
    }

    private String buildReport(
            String repositoryName,
            MavenRepositoryScannerService.MavenScanResult result,
            Map<String, List<ReportFinding>> findings,
            boolean initialReport) {

        StringBuilder body = new StringBuilder();
        body.append("Hello,\n\n");
        body.append(initialReport
                ? "Your initial VulnWatch dependency scan has completed.\n\n"
                : "VulnWatch detected new dependency vulnerabilities.\n\n");

        body.append("Repository: ").append(repositoryName).append('\n');
        body.append("POM: ").append(result.pomPath()).append('\n');
        body.append("Scan time: ").append(Instant.now()).append('\n');
        body.append("Dependencies: ").append(result.totalDependencies()).append('\n');
        body.append("Scanned: ").append(result.scannedDependencies()).append('\n');
        body.append("Unresolved: ").append(result.unresolvedDependencies()).append('\n');
        body.append("Vulnerable dependencies: ")
                .append(result.vulnerableDependencies()).append('\n');
        body.append("CVEs in this email: ").append(findings.size()).append("\n\n");

        if (findings.isEmpty()) {
            body.append("No vulnerability findings were detected.\n");
        } else {
            body.append("Vulnerability findings\n----------------------\n\n");
            for (Map.Entry<String, List<ReportFinding>> entry : findings.entrySet()) {
                body.append(entry.getKey()).append('\n');
                for (ReportFinding finding : entry.getValue()) {
                    body.append("Dependency: ").append(finding.dependency()).append('\n');
                    body.append("Severity: ").append(orUnknown(finding.severity())).append('\n');
                    if (finding.cvss() != null) {
                        body.append("CVSS: ").append(finding.cvss()).append('\n');
                    }
                    body.append("Status: ").append(orUnknown(finding.status())).append('\n');
                    if (finding.title() != null) {
                        body.append("Title: ").append(finding.title()).append('\n');
                    }
                    if (finding.description() != null) {
                        body.append("Description: ")
                                .append(truncate(finding.description(), 1000)).append('\n');
                    }
                    if (!finding.references().isEmpty()) {
                        body.append("References:\n");
                        finding.references().stream().limit(4)
                                .forEach(ref -> body.append(" - ").append(ref).append('\n'));
                    }
                    body.append('\n');
                }
            }
        }

        body.append("\nPlease review the CVE references and upgrade to a maintainer-confirmed fixed version.\n");
        body.append("\nThis is an automatic VulnWatch report.");
        return body.toString();
    }

    private static String normalizePomPath(String pomPath) {
        if (pomPath == null || pomPath.isBlank()) {
            throw new IllegalArgumentException("pomPath is required.");
        }
        String normalized = pomPath.trim().replace('\\', '/');
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        if (normalized.contains("..")) {
            throw new IllegalArgumentException("pomPath must not contain '..'.");
        }
        return normalized;
    }

    private static String orUnknown(String value) {
        return value == null || value.isBlank() ? "UNKNOWN" : value;
    }

    private static String truncate(String value, int maxLength) {
        return value.length() <= maxLength
                ? value : value.substring(0, maxLength - 1) + "…";
    }


    public static class ScanExecutionException extends RuntimeException {
        public ScanExecutionException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private record ReportFinding(
            String cveId,
            String title,
            String severity,
            Double cvss,
            String description,
            String dependency,
            String status,
            List<String> references) {
    }
}
