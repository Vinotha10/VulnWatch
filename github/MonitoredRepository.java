package CVE.com.example.Security.App.github;

import jakarta.persistence.*;
import lombok.Setter;

import java.time.Instant;

@Entity
@Table(name = "monitored_repositories",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_github_repository_id",
                columnNames = "github_repository_id"))

public class MonitoredRepository {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Setter
    @Column(name = "github_repository_id", nullable = false)
    private Long githubRepositoryId;

    @Setter
    @Column(nullable = false)
    private String name;

    @Setter
    @Column(name = "full_name", nullable = false)
    private String fullName;

    @Setter
    @Column(name = "html_url", nullable = false)
    private String htmlUrl;

    @Setter
    @Column(name = "default_branch")
    private String defaultBranch;

    @Setter
    @Column(name = "private_repository")
    private boolean privateRepository;

    @Setter
    @Column(name = "monitoring_enabled", nullable = false)
    private boolean monitoringEnabled = true;

    @Setter
    @Column(name = "alert_email")
    private String alertEmail;

    @Setter
    @Column(name = "pom_path")
    private String pomPath;

    @Setter
    @Column(name = "last_scan_at")
    private Instant lastScanAt;

    @Setter
    @Column(name = "next_scan_at")
    private Instant nextScanAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    protected void onCreate() {
        Instant now = Instant.now();
        createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = Instant.now();
    }

    public Long getId() { return id; }
    public Long getGithubRepositoryId() { return githubRepositoryId; }
    public String getName() { return name; }
    public String getFullName() { return fullName; }
    public String getHtmlUrl() { return htmlUrl; }
    public String getDefaultBranch() { return defaultBranch; }
    public boolean isPrivateRepository() { return privateRepository; }
    public boolean isMonitoringEnabled() { return monitoringEnabled; }
    public String getAlertEmail() { return alertEmail; }
    public String getPomPath() { return pomPath; }
    public Instant getLastScanAt() { return lastScanAt; }
    public Instant getNextScanAt() { return nextScanAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
