package CVE.com.example.Security.App.github;

import jakarta.persistence.*;
import lombok.Setter;

@Entity
@Table(name = "repository_dependency_scans")
public class RepositoryDependencyScan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Setter
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "repository_scan_id", nullable = false)
    private RepositoryScan repositoryScan;

    @Setter
    @Column(nullable = false)
    private String groupId;

    @Setter
    @Column(nullable = false)
    private String artifactId;

    @Setter
    private String version;

    @Setter
    private String scope;

    @Setter
    @Column(nullable = false)
    private String status;

    @Setter
    private int vulnerabilityCount;

    @Setter
    @Column(columnDefinition = "TEXT")
    private String vulnerabilitiesJson;

    public RepositoryDependencyScan() {
    }

    public Long getId() {
        return id;
    }

    public RepositoryScan getRepositoryScan() {
        return repositoryScan;
    }

    public String getGroupId() {
        return groupId;
    }

    public String getArtifactId() {
        return artifactId;
    }

    public String getVersion() {
        return version;
    }

    public String getScope() {
        return scope;
    }

    public String getStatus() {
        return status;
    }

    public int getVulnerabilityCount() {
        return vulnerabilityCount;
    }

    public String getVulnerabilitiesJson() {
        return vulnerabilitiesJson;
    }

}