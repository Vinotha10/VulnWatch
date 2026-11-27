package CVE.com.example.Security.App.github;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;

@Service
public class MonitoredRepositoryService {

    private static final Logger log =
            LoggerFactory.getLogger(MonitoredRepositoryService.class);

    private final GitHubAppRepositoryService githubService;
    private final MonitoredRepositoryRepository repository;
    private final EmailService emailService;
    private final String defaultPomPath;

    public MonitoredRepositoryService(
            GitHubAppRepositoryService githubService,
            MonitoredRepositoryRepository repository,
            EmailService emailService,
            @Value("${app.monitoring.default-pom-path:pom.xml}") String defaultPomPath) {

        this.githubService = githubService;
        this.repository = repository;
        this.emailService = emailService;
        this.defaultPomPath = defaultPomPath;
    }

    @Transactional
    public int registerInstalledRepositories(String alertEmail) {
        if (alertEmail == null || alertEmail.isBlank()) {
            throw new IllegalArgumentException("Alert email is required.");
        }

        String normalizedEmail = alertEmail.trim();
        List<GitHubAppRepositoryService.GitHubRepositoryInfo> githubRepositories =
                githubService.getInstalledRepositories();

        int registeredCount = 0;
        Instant now = Instant.now();

        for (var githubRepo : githubRepositories) {
            var existing = repository.findByGithubRepositoryId(githubRepo.id());
            MonitoredRepository monitoredRepo =
                    existing.orElseGet(MonitoredRepository::new);

            monitoredRepo.setGithubRepositoryId(githubRepo.id());
            monitoredRepo.setName(githubRepo.name());
            monitoredRepo.setFullName(githubRepo.fullName());
            monitoredRepo.setHtmlUrl(githubRepo.htmlUrl());
            monitoredRepo.setDefaultBranch(githubRepo.defaultBranch());
            monitoredRepo.setPrivateRepository(githubRepo.privateRepository());
            monitoredRepo.setAlertEmail(normalizedEmail);
            monitoredRepo.setMonitoringEnabled(true);

            if (monitoredRepo.getPomPath() == null
                    || monitoredRepo.getPomPath().isBlank()) {
                monitoredRepo.setPomPath(defaultPomPath);
            }
            if (monitoredRepo.getNextScanAt() == null) {
                monitoredRepo.setNextScanAt(now);
            }

            repository.save(monitoredRepo);
            if (existing.isEmpty()) {
                registeredCount++;
            }
        }

        String repositoryNames = githubRepositories.isEmpty()
                ? "No repositories were found in the GitHub App installation."
                : githubRepositories.stream()
                        .map(GitHubAppRepositoryService.GitHubRepositoryInfo::fullName)
                        .reduce((first, second) -> first + "\n" + second)
                        .orElse("");

        String emailBody = """
                Hello,

                Your GitHub repositories have been registered for VulnWatch monitoring.

                Repositories currently connected:
                %s

                VulnWatch will scan the repositories on its scheduled scanning cycle
                and email you when new dependency vulnerabilities are detected.

                This is an automatic confirmation email.
                """.formatted(repositoryNames);

        try {
            emailService.sendEmail(
                    normalizedEmail,
                    "VulnWatch - Monitoring registration confirmation",
                    emailBody);
        } catch (MailException exception) {
            log.error("Registration succeeded but confirmation email could not be sent to {}",
                    normalizedEmail, exception);
        }
        return registeredCount;
    }

    public List<MonitoredRepository> getMonitoredRepositories() {
        return repository.findAll();
    }
}