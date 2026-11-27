
package CVE.com.example.Security.App.github;

import org.springframework.stereotype.Service;
import org.w3c.dom.*;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

@Service
public class MavenDependencyExtractor {

    public List<MavenDependency> extract(String pomXml) {

        List<MavenDependency> dependencies = new ArrayList<>();

        try {
            DocumentBuilderFactory factory =
                    DocumentBuilderFactory.newInstance();

            factory.setFeature(
                    "http://apache.org/xml/features/disallow-doctype-decl",
                    true);

            factory.setFeature(
                    "http://xml.org/sax/features/external-general-entities",
                    false);

            factory.setFeature(
                    "http://xml.org/sax/features/external-parameter-entities",
                    false);

            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);

            Document document = factory.newDocumentBuilder()
                    .parse(new ByteArrayInputStream(
                            pomXml.getBytes(StandardCharsets.UTF_8)));

            Element root = document.getDocumentElement();

            String projectGroupId = childText(root, "groupId");
            String projectVersion = childText(root, "version");

            Element parent = firstChild(root, "parent");

            if (projectGroupId == null && parent != null) {
                projectGroupId = childText(parent, "groupId");
            }

            if (projectVersion == null && parent != null) {
                projectVersion = childText(parent, "version");
            }

            Element properties = firstChild(root, "properties");

            Element dependencyManagement =
                    firstChild(root, "dependencyManagement");

            Element managedDependencies = dependencyManagement == null
                    ? null
                    : firstChild(dependencyManagement, "dependencies");

            Element dependenciesElement =
                    firstChild(root, "dependencies");

            if (dependenciesElement == null) {
                return dependencies;
            }

            NodeList nodes =
                    dependenciesElement.getChildNodes();

            for (int i = 0; i < nodes.getLength(); i++) {

                Node node = nodes.item(i);

                if (!(node instanceof Element dependency) ||
                        !localName(dependency).equals("dependency")) {
                    continue;
                }

                String groupId = resolve(
                        childText(dependency, "groupId"),
                        properties,
                        projectGroupId,
                        projectVersion);

                String artifactId = resolve(
                        childText(dependency, "artifactId"),
                        properties,
                        projectGroupId,
                        projectVersion);

                String version = resolve(
                        childText(dependency, "version"),
                        properties,
                        projectGroupId,
                        projectVersion);

                String scope = childText(dependency, "scope");

                if (version == null && managedDependencies != null) {
                    version = findManagedVersion(
                            managedDependencies,
                            groupId,
                            artifactId,
                            properties,
                            projectGroupId,
                            projectVersion);
                }

                if (groupId != null && artifactId != null) {
                    dependencies.add(new MavenDependency(
                            groupId,
                            artifactId,
                            version,
                            scope == null ? "compile" : scope));
                }
            }

        } catch (Exception e) {
            throw new IllegalArgumentException(
                    "Unable to parse Maven pom.xml: " + e.getMessage(), e);
        }

        return dependencies;
    }

    private String findManagedVersion(
            Element managedDependencies,
            String groupId,
            String artifactId,
            Element properties,
            String projectGroupId,
            String projectVersion) {

        NodeList nodes = managedDependencies.getChildNodes();

        for (int i = 0; i < nodes.getLength(); i++) {

            Node node = nodes.item(i);

            if (!(node instanceof Element dependency) ||
                    !localName(dependency).equals("dependency")) {
                continue;
            }

            String managedGroup = resolve(
                    childText(dependency, "groupId"),
                    properties, projectGroupId, projectVersion);

            String managedArtifact = resolve(
                    childText(dependency, "artifactId"),
                    properties, projectGroupId, projectVersion);

            if (groupId.equals(managedGroup) &&
                    artifactId.equals(managedArtifact)) {

                return resolve(
                        childText(dependency, "version"),
                        properties, projectGroupId, projectVersion);
            }
        }
        return null;
    }

    private String resolve(
            String value,
            Element properties,
            String projectGroupId,
            String projectVersion) {

        if (value == null) {
            return null;
        }

        for (int i = 0; i < 10 && value.contains("${"); i++) {

            int start = value.indexOf("${");
            int end = value.indexOf("}", start);

            if (end < 0) {
                break;
            }

            String key = value.substring(start + 2, end);
            String replacement = null;

            if (key.equals("project.version") ||
                    key.equals("pom.version")) {
                replacement = projectVersion;
            } else if (key.equals("project.groupId") ||
                    key.equals("pom.groupId")) {
                replacement = projectGroupId;
            } else if (properties != null) {
                replacement = childText(properties, key);
            }

            if (replacement == null) {
                break;
            }

            value = value.substring(0, start) +
                    replacement +
                    value.substring(end + 1);
        }

        return value.trim();
    }

    private String childText(Element parent, String name) {

        Element child = firstChild(parent, name);

        if (child == null) {
            return null;
        }

        String value = child.getTextContent().trim();
        return value.isEmpty() ? null : value;
    }

    private Element firstChild(Element parent, String name) {

        if (parent == null) {
            return null;
        }

        NodeList nodes = parent.getChildNodes();

        for (int i = 0; i < nodes.getLength(); i++) {

            Node node = nodes.item(i);

            if (node instanceof Element element &&
                    localName(element).equals(name)) {
                return element;
            }
        }
        return null;
    }

    private String localName(Element element) {

        return element.getLocalName() != null
                ? element.getLocalName()
                : element.getTagName().replaceFirst("^.*:", "");
    }
}
