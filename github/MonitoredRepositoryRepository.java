package CVE.com.example.Security.App.github;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface MonitoredRepositoryRepository extends JpaRepository<MonitoredRepository, Long> {
    Optional<MonitoredRepository> findByGithubRepositoryId(Long githubRepositoryId);
    List<MonitoredRepository> findByMonitoringEnabledTrue();
}
