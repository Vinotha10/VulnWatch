
package CVE.com.example.Security.App.source;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;
import java.io.ByteArrayInputStream;
import java.util.Map;
import java.util.HashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

@Service
public class CweCatalogService {

    private static final Logger log =
            LoggerFactory.getLogger(CweCatalogService.class);

    private static final String CWE_URL =
            "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip";

    private final Map<String, String> names = new HashMap<>();

    @PostConstruct
    public void loadCatalog() {
        try {
            byte[] zipBytes = RestClient.create()
                    .get()
                    .uri(CWE_URL)
                    .retrieve()
                    .body(byte[].class);

            if (zipBytes == null) {
                throw new IllegalStateException("Empty CWE catalogue");
            }

            XMLInputFactory factory = XMLInputFactory.newFactory();
            factory.setProperty(
                    XMLInputFactory.SUPPORT_DTD, false);
            factory.setProperty(
                    "javax.xml.stream.isSupportingExternalEntities",
                    false);

            try (ZipInputStream zip =
                         new ZipInputStream(
                                 new ByteArrayInputStream(zipBytes))) {

                ZipEntry entry;

                while ((entry = zip.getNextEntry()) != null) {

                    if (!entry.getName().toLowerCase().endsWith(".xml")) {
                        continue;
                    }

                    XMLStreamReader reader =
                            factory.createXMLStreamReader(zip);

                    while (reader.hasNext()) {

                        if (reader.next() == XMLStreamConstants.START_ELEMENT
                                && "Weakness".equals(reader.getLocalName())) {

                            String id = reader.getAttributeValue(null, "ID");
                            String name = reader.getAttributeValue(null, "Name");

                            if (id != null && name != null) {
                                names.put("CWE-" + id, name);
                            }
                        }
                    }

                    reader.close();
                    break;
                }
            }

            log.info("MITRE CWE catalogue loaded: {} weakness names",
                    names.size());

            if (names.isEmpty()) {
                log.warn("MITRE CWE catalogue loaded but no entries were found");
            }

        } catch (Exception e) {
            log.error("Unable to load MITRE CWE catalogue", e);
        }
    }

    public String getName(String cweId) {

        if (cweId == null || cweId.isBlank()) {
            return "Unclassified";
        }
        return names.getOrDefault(
                cweId,
                "Unclassified (" + cweId + ")"
        );
    }
}
