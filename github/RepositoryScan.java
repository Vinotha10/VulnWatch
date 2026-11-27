package CVE.com.example.Security.App.github;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.Instant;

@Entity
@Table(name = "repository_scans")
public class RepositoryScan {

    @Getter
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Getter
    @Setter
    @ManyToOne(optional = false)
    @JoinColumn(name = "repository_id")
    private MonitoredRepository repository;

    @Getter
    @Setter private Instant startedAt;
    @Getter
    @Setter private Instant finishedAt;
    @Getter
    @Setter private String status;
    @Getter
    @Setter private int totalDependencies;
    @Getter
    @Setter private int scannedDependencies;
    @Getter
    @Setter private int unresolvedDependencies;
    @Getter
    @Setter private int vulnerableDependencies;

    @Setter
    @Column(name = "report_email_sent")
    private Boolean reportEmailSent = Boolean.FALSE;

    @Getter
    @Setter
    @Column(columnDefinition = "text")
    private String errorMessage;

    public boolean isReportEmailSent() { return Boolean.TRUE.equals(reportEmailSent); }
}
