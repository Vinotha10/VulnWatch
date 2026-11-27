package CVE.com.example.Security.App.github;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface RepositoryDependencyScanRepository
        extends JpaRepository<RepositoryDependencyScan, Long> {

    List<RepositoryDependencyScan> findByRepositoryScan_Id(Long repositoryScanId);

    List<RepositoryDependencyScan> findByRepositoryScan_IdOrderByIdAsc(Long repositoryScanId);
}
