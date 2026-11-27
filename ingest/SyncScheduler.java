package CVE.com.example.Security.App.ingest;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class SyncScheduler implements ApplicationRunner {

    private final IngestionService ingestion;

    public SyncScheduler(IngestionService ingestion) {
        this.ingestion = ingestion;
    }

    @Override
    public void run(ApplicationArguments args) {
        ingestion.ensureProducts();
    }

    @Scheduled(initialDelayString = "${vulnwatch.initial-delay-ms:15000}",
            fixedDelayString = "${vulnwatch.sync-interval-ms:900000}")
    public void scheduledSync() {
        ingestion.runAll();
    }
}
