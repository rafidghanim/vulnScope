/**
 * Pluggable scanner modules, vulnerability-detection strategies, content matchers, and the
 * retained passive technology-detector hierarchy.
 *
 * <p>Implementations consume already collected domain data and return findings or observations.
 * They must not manipulate JavaFX state. Modules that need network data rely on responses already
 * present in {@link com.vulnscope.model.ScanContext}; URL fetching belongs to the service layer.</p>
 */
package com.vulnscope.scanner;
