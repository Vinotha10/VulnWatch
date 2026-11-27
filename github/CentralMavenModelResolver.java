
package CVE.com.example.Security.App.github;

import org.apache.maven.model.Dependency;
import org.apache.maven.model.Parent;
import org.apache.maven.model.Repository;
import org.apache.maven.model.building.ModelSource;
import org.apache.maven.model.building.UrlModelSource;
import org.apache.maven.model.resolution.InvalidRepositoryException;
import org.apache.maven.model.resolution.ModelResolver;
import org.apache.maven.model.resolution.UnresolvableModelException;

import java.net.URL;

public class CentralMavenModelResolver implements ModelResolver {

    private static final String CENTRAL =
            "https://repo.maven.apache.org/maven2/";

    @Override
    public ModelSource resolveModel(
            String groupId,
            String artifactId,
            String version)
            throws UnresolvableModelException {

        try {
            if (!validCoordinate(groupId) ||
                    !validCoordinate(artifactId) ||
                    !validCoordinate(version)) {
                throw new IllegalArgumentException(
                        "Invalid Maven coordinates.");
            }

            String path = groupId.replace('.', '/') + "/"
                    + artifactId + "/"
                    + version + "/"
                    + artifactId + "-"
                    + version + ".pom";

            URL url = new URL(CENTRAL + path);

            return new UrlModelSource(url);

        } catch (Exception e) {
            throw new UnresolvableModelException(
                    "Unable to resolve Maven POM: "
                            + groupId + ":" + artifactId + ":" + version,
                    groupId,
                    artifactId,
                    version,
                    e
            );
        }
    }

    @Override
    public ModelSource resolveModel(Parent parent)
            throws UnresolvableModelException {

        return resolveModel(
                parent.getGroupId(),
                parent.getArtifactId(),
                parent.getVersion()
        );
    }

    @Override
    public ModelSource resolveModel(Dependency dependency)
            throws UnresolvableModelException {

        return resolveModel(
                dependency.getGroupId(),
                dependency.getArtifactId(),
                dependency.getVersion()
        );
    }

    @Override
    public void addRepository(Repository repository)
            throws InvalidRepositoryException {
            }

    @Override
    public void addRepository(
            Repository repository,
            boolean replace)
            throws InvalidRepositoryException {
        addRepository(repository);
    }

    @Override
    public ModelResolver newCopy() {
        return new CentralMavenModelResolver();
    }

    private boolean validCoordinate(String value) {
        return value != null &&
                value.matches("[A-Za-z0-9_.+-]+");
    }
}
