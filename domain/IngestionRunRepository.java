package CVE.com.example.Security.App.domain;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface IngestionRunRepository extends JpaRepository<IngestionRun, Long> {

    Optional<IngestionRun> findFirstByProductAndSourceAndStatusOrderByStartedAtDesc(
            String product, String source, String status);

    Optional<IngestionRun> findFirstByStatusOrderByFinishedAtDesc(String status);

    List<IngestionRun> findTop30ByOrderByStartedAtDesc();
}
