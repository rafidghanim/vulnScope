package com.vulnscope.controller;

import com.vulnscope.model.Endpoint;
import com.vulnscope.model.ScanResult;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import javafx.beans.property.ObjectProperty;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.beans.property.StringProperty;

/**
 * Shared, non-static JavaFX selection state for cross-page scan relationships.
 *
 * <p>The selected scan is the authoritative scope. Changing it clears any endpoint selected for
 * the previous scan, preventing cross-site detail leakage. Controllers may observe the JavaFX
 * properties or update them through the selection methods; scanner services never depend on this
 * presentation object.</p>
 */
public class ScanSelectionContext {
    private final StringProperty selectedScanId = new SimpleStringProperty();
    private final ObjectProperty<URI> selectedOrigin = new SimpleObjectProperty<>();
    private final ObjectProperty<Endpoint> selectedEndpoint = new SimpleObjectProperty<>();
    /** Selects a persisted scan instance and derives its normalized origin. */
    public void selectScan(ScanResult result) {
        String nextId = result == null ? null : result.getId();
        if (!java.util.Objects.equals(selectedScanId.get(), nextId)) selectedEndpoint.set(null);
        selectedScanId.set(nextId);
        selectedOrigin.set(result == null ? null : result.getOrigin() != null ? result.getOrigin()
                : OriginUtil.normalizeOrigin(URI.create(result.getTarget().getUrl())));
    }
    public String getSelectedScanId() { return selectedScanId.get(); }
    public StringProperty selectedScanIdProperty() { return selectedScanId; }
    public URI getSelectedOrigin() { return selectedOrigin.get(); }
    public ObjectProperty<URI> selectedOriginProperty() { return selectedOrigin; }
    public Endpoint getSelectedEndpoint() { return selectedEndpoint.get(); }
    /** Selects an endpoint that belongs to the currently selected scan. */
    public void selectEndpoint(Endpoint endpoint) { selectedEndpoint.set(endpoint); }
    public ObjectProperty<Endpoint> selectedEndpointProperty() { return selectedEndpoint; }
}
