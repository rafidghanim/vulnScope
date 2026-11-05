/**
 * Domain models exchanged by the scanner, repositories, services, persistence layer, and UI.
 *
 * <p>{@link com.vulnscope.model.ScanContext} is the mutable, in-progress assessment state;
 * {@link com.vulnscope.model.ScanResult} is the persisted completed snapshot. Models do not
 * depend on JavaFX views or controllers.</p>
 */
package com.vulnscope.model;
