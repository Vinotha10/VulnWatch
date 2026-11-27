package CVE.com.example.Security.App.domain;

import jakarta.persistence.*;
import lombok.Setter;

import java.time.Instant;

@Entity
@Table(name = "ingestion_run")
public class IngestionRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Setter
    private String product;
    @Setter
    private String source;
    @Setter
    private Instant startedAt;
    @Setter
    private Instant finishedAt;
    @Setter
    private int fetched;
    @Setter
    private int newCount;
    @Setter
    private String status;

    @Setter
    @Column(length = 1000)
    private String message;

    public Long getId() { return id; }
    public String getProduct() { return product; }

    public String getSource() { return source; }

    public Instant getStartedAt() { return startedAt; }

    public Instant getFinishedAt() { return finishedAt; }

    public int getFetched() { return fetched; }

    public int getNewCount() { return newCount; }

    public String getStatus() { return status; }

    public String getMessage() { return message; }
}
