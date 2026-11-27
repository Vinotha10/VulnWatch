package CVE.com.example.Security.App.github;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;

@Component
public class RepositoryScanScheduler {

    private static final Logger log =
            LoggerFactory.getLogger(RepositoryScanScheduler.class);

    private final MonitoredRepositoryRepository repositoryRepository;
    private final RepositoryScanExecutionService scanExecutionService;
    private final String defaultPomPath;

    public RepositoryScanScheduler(
            MonitoredRepositoryRepository repositoryRepository,
            RepositoryScanExecutionService scanExecutionService,
            @Value("${app.monitoring.default-pom-path:pom.xml}") String defaultPomPath) {

        this.repositoryRepository = repositoryRepository;
        this.scanExecutionService = scanExecutionService;
        this.defaultPomPath = defaultPomPath;
    }

    @Scheduled(fixedDelayString = "${app.monitoring.scheduler-check-ms:60000}")
    public void scanDueRepositories() {
        Instant now = Instant.now();
        List<MonitoredRepository> enabled =
                repositoryRepository.findByMonitoringEnabledTrue();

        for (MonitoredRepository repository : enabled) {
            Instant dueAt = repository.getNextScanAt();

            if (dueAt != null && dueAt.isAfter(now)) {
                continue;
            }

            String pomPath = repository.getPomPath();
            if (pomPath == null || pomPath.isBlank()) {
                pomPath = defaultPomPath;
            }

            try {
                log.info("Starting scheduled VulnWatch scan for {} using POM {}",
                        repository.getFullName(), pomPath);
                scanExecutionService.scan(repository.getId(), pomPath);
            } catch (Exception exception) {
                log.error("Scheduled VulnWatch scan failed for {}",
                        repository.getFullName(), exception);
            }
        }
    }
}
