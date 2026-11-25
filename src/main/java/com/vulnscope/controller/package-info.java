/**
 * JavaFX controllers and shared presentation state for VulnScope.
 *
 * <p>Controllers translate user actions into service calls and project domain results into
 * JavaFX controls. They must not perform HTTP collection, crawling, matching, persistence
 * serialization, or secret analysis. {@link com.vulnscope.controller.MainController} owns
 * page composition, while {@link com.vulnscope.controller.ScanSelectionContext} shares the
 * selected scan and endpoint without global mutable state.</p>
 */
package com.vulnscope.controller;
