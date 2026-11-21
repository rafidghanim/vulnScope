/**
 * Application services that orchestrate scans, HTTP collection, crawling, fingerprinting,
 * matching, querying, history persistence, and report export.
 *
 * <p>The service layer is independent of JavaFX. Its dependencies are assembled by
 * {@link com.vulnscope.service.ServiceRegistry} and are called by thin page controllers.</p>
 */
package com.vulnscope.service;
