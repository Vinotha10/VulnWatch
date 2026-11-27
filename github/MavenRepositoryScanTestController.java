package CVE.com.example.Security.App.github;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/github-app")
public class MavenRepositoryScanTestController {

    private final MavenRepositoryScannerService scannerService;

    public MavenRepositoryScanTestController(
            MavenRepositoryScannerService scannerService) {
        this.scannerService = scannerService;
    }

    @GetMapping("/test-repository-scan")
    public MavenRepositoryScannerService.MavenScanResult testScan() {

        return scannerService.scanRepository(
                "Vinotha10/java-project",
                "Expense-Tracker/pom.xml"
        );
    }
}
