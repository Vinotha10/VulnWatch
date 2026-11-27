package CVE.com.example.Security.App.github;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.Base64;

@Service
public class ProjectVersionDetector {

    private final RestClient github = RestClient.builder()
            .baseUrl("https://api.github.com")
            .defaultHeader("Accept", "application/vnd.github+json")
            .defaultHeader("User-Agent", "VulnWatch")
            .defaultHeader("X-GitHub-Api-Version", "2022-11-28")
            .build();

    private static final Pattern VERSION =
            Pattern.compile("^[0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?:[-+][A-Za-z0-9.-]+)?$");

    private static final Pattern MAVEN_PROPERTY =
            Pattern.compile("<([A-Za-z0-9_.-]*(?:tomcat|postgres)[A-Za-z0-9_.-]*)>\\s*([^<]+)\\s*</\\1>",
                    Pattern.CASE_INSENSITIVE);

    private static final Pattern MAVEN_DEPENDENCY =
            Pattern.compile("<dependency>(.*?)</dependency>", Pattern.DOTALL);

    private static final Pattern TAG =
            Pattern.compile("<([A-Za-z]+)>\\s*([^<]+)\\s*</\\1>");

    private static final Pattern MAVEN_PROPERTY_REF =
            Pattern.compile("^\\$\\{([^}]+)}$");

    private static final Pattern TOMCAT_IMAGE =
            Pattern.compile("(?i)(?:image:\\s*|FROM\\s+)(?:docker\\.io/library/)?tomcat:([A-Za-z0-9_.-]+)");

    private static final Pattern POSTGRES_IMAGE =
            Pattern.compile("(?i)(?:image:\\s*|FROM\\s+)(?:docker\\.io/library/)?postgres:([A-Za-z0-9_.-]+)");

    private static final Pattern GRADLE_TOMCAT =
            Pattern.compile("(?i)(?:org\\.apache\\.tomcat|tomcat-embed-core)[\"': ]+[^\\n]*?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)");

    private static final Pattern GRADLE_POSTGRES =
            Pattern.compile("(?i)postgres(?:ql)?\\s*[:\"']\\s*([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)");

    public Map<String, Object> detect(
            String owner,
            String repo,
            List<?> files) {

        List<Map<String, String>> tomcatFindings = new ArrayList<>();
        List<Map<String, String>> embeddedTomcatEvidence = new ArrayList<>();
        List<Map<String, String>> postgresFindings = new ArrayList<>();

        Map<String, String> mavenProperties = new HashMap<>();

        List<FileContent> contents = new ArrayList<>();

        for (Object item : files) {
            if (!(item instanceof Map<?, ?> file)) {
                continue;
            }

            String path = String.valueOf(file.get("path"));
            String type = String.valueOf(file.get("type"));

            if (!"blob".equals(type) || !isCandidateFile(path)) {
                continue;
            }

            Object sizeValue = file.get("size");

            if (sizeValue instanceof Number) {
                Number fileSize = (Number) sizeValue;

                if (fileSize.longValue() > 1000000L) {
                    continue;
                }}

            String sha = String.valueOf(file.get("sha"));

            if (sha.isBlank() || "null".equals(sha)) {
                continue;
            }

            String content = fetchBlob(owner, repo, sha);

            if (content != null && !content.isBlank()) {
                contents.add(new FileContent(path, content));
            }
        }

        for (FileContent file : contents) {
            if (file.path().endsWith("pom.xml")) {
                Matcher matcher = MAVEN_PROPERTY.matcher(file.content());

                while (matcher.find()) {
                    mavenProperties.put(
                            matcher.group(1),
                            matcher.group(2).trim());
                }
            }
        }

        for (FileContent file : contents) {

            String path = file.path();
            String content = file.content();

            if (path.endsWith("pom.xml")) {
                detectMaven(content, path, mavenProperties,
                        tomcatFindings, embeddedTomcatEvidence);
            }

            if (path.endsWith(".gradle")
                    || path.endsWith(".gradle.kts")) {
                detectGradle(content, path,
                        tomcatFindings, postgresFindings);
            }

            if (isDeploymentFile(path)) {
                detectImages(content, path,
                        tomcatFindings, postgresFindings);
            }
        }

        return Map.of(
                "tomcat", buildTomcatResult(
                        tomcatFindings, embeddedTomcatEvidence),
                "postgresql", buildResult(postgresFindings),
                "filesInspected", contents.size()
        );
    }

    private String fetchBlob(String owner, String repo, String sha) {

        try {
            Map<String, Object> response = github.get()
                    .uri("/repos/{owner}/{repo}/git/blobs/{sha}",
                            owner, repo, sha)
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});

            if (response == null
                    || !"base64".equals(response.get("encoding"))) {
                return null;
            }

            String encoded = String.valueOf(response.get("content"))
                    .replaceAll("\\s", "");

            byte[] decoded = Base64.getDecoder().decode(encoded);

            return new String(decoded, StandardCharsets.UTF_8);

        } catch (Exception e) {
            return null;
        }
    }

    private boolean isCandidateFile(String path) {

        String name = path.substring(path.lastIndexOf('/') + 1);

        return name.equals("pom.xml")
                || name.equals("build.gradle")
                || name.equals("build.gradle.kts")
                || name.equals("Dockerfile")
                || name.equals("docker-compose.yml")
                || name.equals("docker-compose.yaml")
                || name.equals("compose.yml")
                || name.equals("compose.yaml")
                || name.equals("values.yaml")
                || name.equals("values.yml")
                || name.endsWith(".yaml")
                || name.endsWith(".yml");
    }

    private boolean isDeploymentFile(String path) {

        String lower = path.toLowerCase(Locale.ROOT);

        return lower.endsWith("dockerfile")
                || lower.endsWith(".yaml")
                || lower.endsWith(".yml");
    }

    private String fetchManagedTomcatVersion(String springBootVersion) {

        if (springBootVersion == null
                || !VERSION.matcher(springBootVersion).matches()) {
            return null;
        }

        String pomUrl =
                "https://repo.maven.apache.org/maven2/org/springframework/boot/"
                        + "spring-boot-dependencies/"
                        + springBootVersion
                        + "/spring-boot-dependencies-"
                        + springBootVersion
                        + ".pom";

        try {
            String pom = RestClient.create()
                    .get()
                    .uri(pomUrl)
                    .retrieve()
                    .body(String.class);

            if (pom == null) {
                return null;
            }

            Pattern propertyPattern = Pattern.compile(
                    "<tomcat\\.version>\\s*([^<]+)\\s*</tomcat\\.version>");

            Matcher matcher = propertyPattern.matcher(pom);

            if (matcher.find()) {
                String version = matcher.group(1).trim();

                return VERSION.matcher(version).matches()
                        ? version : null;
            }

        } catch (Exception e) {
        }
        return null;
    }


    private void detectMaven(
            String content,
            String path,
            Map<String, String> properties,
            List<Map<String, String>> findings,
            List<Map<String, String>> embeddedEvidence) {

        String springBootVersion = null;

        Pattern parentPattern =
                Pattern.compile("<parent>(.*?)</parent>", Pattern.DOTALL);

        Matcher parentMatcher = parentPattern.matcher(content);

        if (parentMatcher.find()) {

            String parent = parentMatcher.group(1);

            Map<String, String> parentTags = new HashMap<>();
            Matcher tagMatcher = TAG.matcher(parent);

            while (tagMatcher.find()) {
                parentTags.put(
                        tagMatcher.group(1),
                        tagMatcher.group(2).trim());
            }

            if ("org.springframework.boot".equals(parentTags.get("groupId"))
                    && "spring-boot-starter-parent".equals(
                    parentTags.get("artifactId"))) {

                springBootVersion = parentTags.get("version");

                embeddedEvidence.add(Map.of(
                        "file", path,
                        "source", "Spring Boot parent POM",
                        "springBootVersion",
                        springBootVersion == null
                                ? "not specified" : springBootVersion
                ));
            }
        }

        String managedTomcatVersion = properties.get("tomcat.version");

        if (managedTomcatVersion == null
                && springBootVersion != null) {

            managedTomcatVersion =
                    fetchManagedTomcatVersion(springBootVersion);
        }

        Matcher dependencyMatcher = MAVEN_DEPENDENCY.matcher(content);

        while (dependencyMatcher.find()) {

            String dependency = dependencyMatcher.group(1);

            Map<String, String> tags = new HashMap<>();
            Matcher tagMatcher = TAG.matcher(dependency);

            while (tagMatcher.find()) {
                tags.put(tagMatcher.group(1),
                        tagMatcher.group(2).trim());
            }

            String groupId = tags.get("groupId");
            String artifactId = tags.get("artifactId");
            String version = tags.get("version");

            if (groupId == null || artifactId == null) {
                continue;
            }

            boolean isSpringWeb =
                    groupId.equals("org.springframework.boot")
                            && artifactId.equals("spring-boot-starter-web");

            boolean isTomcatStarter =
                    groupId.equals("org.springframework.boot")
                            && artifactId.equals("spring-boot-starter-tomcat");

            boolean isTomcat =
                    groupId.equals("org.apache.tomcat")
                            || groupId.equals("org.apache.tomcat.embed");

            if (isSpringWeb || isTomcatStarter) {

                embeddedEvidence.add(Map.of(
                        "file", path,
                        "source", isSpringWeb
                                ? "Spring Boot Web starter"
                                : "Spring Boot Tomcat starter",
                        "artifact", artifactId
                ));
            }

            if (!isTomcat) {
                continue;
            }

            if (version != null) {
                Matcher ref = MAVEN_PROPERTY_REF.matcher(version);

                if (ref.matches()) {
                    version = properties.get(ref.group(1));
                }
            }

            if (version == null) {
                version = managedTomcatVersion;
            }

            addFinding(findings, version, path,
                    "Maven Tomcat dependency: " + artifactId);
        }

        if (!embeddedEvidence.isEmpty()
                && managedTomcatVersion != null) {

            addFinding(findings, managedTomcatVersion, path,
                    "Spring Boot managed embedded Tomcat version");
        }
    }


    private void detectGradle(
            String content,
            String path,
            List<Map<String, String>> tomcat,
            List<Map<String, String>> postgres) {

        Matcher tomcatMatcher = GRADLE_TOMCAT.matcher(content);

        while (tomcatMatcher.find()) {
            addFinding(tomcat, tomcatMatcher.group(1), path,
                    "Gradle Tomcat dependency");
        }

    }

    private void detectImages(
            String content,
            String path,
            List<Map<String, String>> tomcat,
            List<Map<String, String>> postgres) {

        Matcher tomcatMatcher = TOMCAT_IMAGE.matcher(content);

        while (tomcatMatcher.find()) {
            addFinding(tomcat, tomcatMatcher.group(1), path,
                    "Tomcat container image");
        }

        Matcher postgresMatcher = POSTGRES_IMAGE.matcher(content);

        while (postgresMatcher.find()) {
            addFinding(postgres, postgresMatcher.group(1), path,
                    "PostgreSQL server container image");
        }
    }

    private void addFinding(
            List<Map<String, String>> findings,
            String version,
            String path,
            String source) {

        if (version == null || !VERSION.matcher(version).matches()) {
            return;
        }

        Map<String, String> finding = Map.of(
                "version", version,
                "file", path,
                "source", source
        );

        if (!findings.contains(finding)) {
            findings.add(finding);
        }
    }


    private Map<String, Object> buildTomcatResult(
            List<Map<String, String>> findings,
            List<Map<String, String>> embeddedEvidence) {

        Set<String> versions = new LinkedHashSet<>();

        for (Map<String, String> finding : findings) {
            versions.add(finding.get("version"));
        }

        boolean embedded = !embeddedEvidence.isEmpty();

        String status;

        if (versions.size() > 1) {
            status = "NEEDS_CONFIRMATION";
        } else if (versions.size() == 1) {
            status = "DETECTED";
        } else if (embedded) {
            status = "EMBEDDED_VERSION_NOT_RESOLVED";
        } else {
            status = "NOT_DETECTED";
        }

        Map<String, Object> result = new LinkedHashMap<>();

        result.put("status", status);
        result.put("versions", versions);
        result.put("evidence", findings);
        result.put("embeddedTomcat", embedded);
        result.put("embeddedEvidence", embeddedEvidence);

        return result;
    }

    private Map<String, Object> buildResult(
            List<Map<String, String>> findings) {

        Set<String> versions = new LinkedHashSet<>();

        for (Map<String, String> finding : findings) {
            versions.add(finding.get("version"));
        }

        String status;

        if (versions.isEmpty()) {
            status = "NOT_DETECTED";
        } else if (versions.size() == 1) {
            status = "DETECTED";
        } else {
            status = "NEEDS_CONFIRMATION";
        }

        return Map.of(
                "status", status,
                "versions", versions,
                "evidence", findings
        );
    }

    private record FileContent(String path, String content) {}
}
