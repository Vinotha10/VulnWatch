
package CVE.com.example.Security.App.github;

import org.apache.maven.model.Dependency;
import org.apache.maven.model.Model;
import org.apache.maven.model.building.DefaultModelBuilderFactory;
import org.apache.maven.model.building.DefaultModelBuildingRequest;
import org.apache.maven.model.building.ModelBuildingException;
import org.apache.maven.model.building.ModelBuildingResult;
import org.apache.maven.model.building.ModelBuilder;
import org.apache.maven.model.building.ModelBuildingRequest;
import org.apache.maven.model.building.StringModelSource;
import org.springframework.stereotype.Service;
import java.util.HashMap;
import java.util.Map;

import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

@Service
public class MavenEffectiveModelService {

    private final ModelBuilder modelBuilder;

    public MavenEffectiveModelService() {
        this.modelBuilder =
                new DefaultModelBuilderFactory().newInstance();
    }

    public List<MavenDependency> resolveDependencies(
            String pomXml) {

        try {
            DefaultModelBuildingRequest request =
                    new DefaultModelBuildingRequest();

            request.setModelSource(
                    new StringModelSource(pomXml));

            request.setModelResolver(
                    new CentralMavenModelResolver());

            request.setValidationLevel(
                    ModelBuildingRequest.VALIDATION_LEVEL_MINIMAL);

            request.setProcessPlugins(false);
            request.setTwoPhaseBuilding(false);
            request.setSystemProperties(System.getProperties());
            request.setUserProperties(new Properties());

            ModelBuildingResult result =
                    modelBuilder.build(request);

            Model effectiveModel = result.getEffectiveModel();

            List<MavenDependency> dependencies =
                    new ArrayList<>();

            Map<String, String> managedVersions = new HashMap<>();

            if (effectiveModel.getDependencyManagement() != null) {
                for (Dependency managed :
                        effectiveModel.getDependencyManagement().getDependencies()) {

                    managedVersions.put(
                            managed.getGroupId() + ":" + managed.getArtifactId(),
                            managed.getVersion()
                    );
                }
            }

            for (Dependency dependency :
                    effectiveModel.getDependencies()) {

                String version = dependency.getVersion();

                if (version == null ||
                        version.equalsIgnoreCase("RELEASE") ||
                        version.equalsIgnoreCase("LATEST")) {

                    String key = dependency.getGroupId() + ":"
                            + dependency.getArtifactId();

                    String managedVersion = managedVersions.get(key);

                    if (managedVersion != null &&
                            !managedVersion.isBlank()) {
                        version = managedVersion;
                    }
                }

                dependencies.add(new MavenDependency(
                        dependency.getGroupId(),
                        dependency.getArtifactId(),
                        version,
                        dependency.getScope() == null
                                ? "compile"
                                : dependency.getScope()
                ));
            }
            return dependencies;

        } catch (ModelBuildingException e) {

            throw new IllegalStateException(
                    "Maven effective model resolution failed: "
                            + e.getMessage(), e);
        }
    }
}
