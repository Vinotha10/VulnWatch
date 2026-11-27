
package CVE.com.example.Security.App.github;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.time.Instant;
import java.util.Date;
import java.util.Map;

@Service
public class GitHubAppTokenService {

    @Value("${github.app.id}")
    private String appId;

    @Value("${github.app.installation-id}")
    private String installationId;

    @Value("${github.app.private-key-path}")
    private String privateKeyPath;

    private final RestClient restClient;

    public GitHubAppTokenService() {
        this.restClient = RestClient.builder()
                .baseUrl("https://api.github.com")
                .defaultHeader(HttpHeaders.ACCEPT,
                        "application/vnd.github+json")
                .defaultHeader(HttpHeaders.USER_AGENT, "VulnWatch")
                .defaultHeader("X-GitHub-Api-Version", "2022-11-28")
                .build();
    }

    public String generateInstallationToken() {

        try {
            RSAPrivateKey privateKey = loadPrivateKey();

            Instant now = Instant.now();

            String jwt = JWT.create()
                    .withIssuer(appId)
                    .withIssuedAt(Date.from(now.minusSeconds(60)))
                    .withExpiresAt(Date.from(now.plusSeconds(8 * 60)))
                    .sign(Algorithm.RSA256(null, privateKey));

            Map<String, Object> response = restClient.post()
                    .uri("/app/installations/{installationId}/access_tokens",
                            installationId)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of())
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});

            if (response == null || response.get("token") == null) {
                throw new IllegalStateException(
                        "GitHub did not return an installation token.");
            }

            return response.get("token").toString();

        } catch (Exception e) {
            throw new IllegalStateException(
                    "GitHub App authentication failed: " + e.getMessage(), e);
        }
    }

    private RSAPrivateKey loadPrivateKey() throws IOException {

        Path path = Path.of(privateKeyPath);

        if (!Files.exists(path)) {
            throw new IllegalStateException(
                    "GitHub private key file not found: " + privateKeyPath);
        }

        JcaPEMKeyConverter converter =
                new JcaPEMKeyConverter()
                        .setProvider(new BouncyCastleProvider());

        try (PEMParser pemParser =
                     new PEMParser(Files.newBufferedReader(path))) {

            Object pemObject = pemParser.readObject();

            PrivateKey privateKey;

            if (pemObject instanceof PEMKeyPair keyPair) {
                privateKey = converter.getKeyPair(keyPair).getPrivate();

            } else if (pemObject instanceof PrivateKeyInfo privateKeyInfo) {
                privateKey = converter.getPrivateKey(privateKeyInfo);

            } else {
                throw new IllegalStateException(
                        "Unsupported PEM private key format.");
            }

            if (!(privateKey instanceof RSAPrivateKey rsaPrivateKey)) {
                throw new IllegalStateException(
                        "The GitHub private key is not an RSA key.");
            }

            return rsaPrivateKey;
        }
    }
}
