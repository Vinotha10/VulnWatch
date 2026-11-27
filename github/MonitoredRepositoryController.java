package CVE.com.example.Security.App.github;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/github-app/monitoring")
public class MonitoredRepositoryController {

    private final MonitoredRepositoryService service;

    public MonitoredRepositoryController(MonitoredRepositoryService service) {
        this.service = service;
    }

    @PostMapping("/register")
    public ResponseEntity<Map<String, Object>> registerRepositories(
            @Valid @RequestBody RegisterMonitoringRequest request) {

        int registeredCount =
                service.registerInstalledRepositories(request.email());

        return ResponseEntity.ok(Map.of(
                "status", "SUCCESS",
                "newRepositoriesRegistered", registeredCount,
                "alertEmail", request.email().trim(),
                "message", "GitHub repositories synchronized and alert email saved."
        ));
    }

    @GetMapping("/repositories")
    public List<MonitoredRepository> getMonitoredRepositories() {
        return service.getMonitoredRepositories();
    }

    public record RegisterMonitoringRequest(
            @NotBlank(message = "Email address is required.")
            @Email(message = "Please enter a valid email address.")
            String email) {
    }
}
