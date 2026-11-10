package com.vulnscope.resources;

import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

class ResourceIntegrityTest {
    private static final List<String> FXML_FILES = List.of(
            "main.fxml", "dashboard.fxml", "scan.fxml", "history.fxml", "info.fxml",
            "endpoints.fxml", "technology.fxml", "recon.fxml", "findings.fxml", "settings.fxml");

    @Test void fxmlResourcesAreWellFormedAndPresent() throws Exception {
        for (String resource : FXML_FILES) {
            try (var stream = getClass().getResourceAsStream("/fxml/" + resource)) {
                assertNotNull(stream, resource);
                assertNotNull(DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(stream));
            }
        }
        assertNotNull(getClass().getResource("/css/application.css"));
        assertNotNull(getClass().getResource("/data/cves.json"));
        assertNotNull(getClass().getResource("/data/fingerprints.json"));
    }

    @Test void controlPlaceholdersAreNodesRatherThanStringAttributes() throws Exception {
        for (String resource : FXML_FILES) {
            try (var stream = getClass().getResourceAsStream("/fxml/" + resource)) {
                assertNotNull(stream, resource);
                var document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(stream);
                for (String tag : List.of("TableView", "ListView", "TreeView")) {
                    NodeList controls = document.getElementsByTagName(tag);
                    for (int index = 0; index < controls.getLength(); index++) {
                        Element control = (Element) controls.item(index);
                        assertFalse(control.hasAttribute("placeholder"),
                                () -> resource + " contains a String placeholder on " + tag + " " + control.getAttribute("fx:id"));
                    }
                }
            }
        }
    }
}
