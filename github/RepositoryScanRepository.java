package CVE.com.example.Security.App.github;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface RepositoryScanRepository extends JpaRepository<RepositoryScan, Long> {
    List<RepositoryScan> findByRepositoryIdOrderByStartedAtDesc(Long repositoryId);
}
