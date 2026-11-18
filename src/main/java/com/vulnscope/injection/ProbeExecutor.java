package com.vulnscope.injection;

import com.vulnscope.exception.ScanException;
import com.vulnscope.injection.InjectionProbe.ParameterLocation;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.service.HttpService;
import java.net.URI;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CancellationException;

/**
 * Shared bounded HTTP probe executor enforcing {@link ScanPolicy} delays, {@link ScanContext}
 * request budgets, and thread interruption/cancellation.
 */
public final class ProbeExecutor {
    private ProbeExecutor() { }

    public static HttpResponseData send(HttpService httpService, InjectionTarget target, String value,
                                        ScanContext context, ScanPolicy policy) throws ScanException {
        if (httpService == null || target == null || context == null) return null;
        delayIfConfigured(policy);
        if ("GET".equals(target.httpMethod())) {
            URI probeUri = target.buildGetUri(value);
            return probeUri == null ? null : httpService.execute(probeUri, "GET", context, Map.of());
        }
        if (target.location() == ParameterLocation.MULTIPART_FORM) {
            String boundary = "----VulnScopeBoundary" + UUID.randomUUID().toString().substring(0, 8);
            byte[] body = target.buildMultipartBody(boundary, value);
            return httpService.executeSafePost(target.uri(), "multipart/form-data; boundary=" + boundary, body, context, Map.of());
        }
        byte[] body = target.buildUrlEncodedBody(value);
        return httpService.executeSafePost(target.uri(), "application/x-www-form-urlencoded", body, context, Map.of());
    }

    public static HttpResponseData executeGetNoFollow(HttpService httpService, URI probeUri,
                                                      ScanContext context, ScanPolicy base) throws ScanException {
        delayIfConfigured(base);
        return httpService.execute(probeUri, "GET", context, Map.of(), false);
    }

    private static void delayIfConfigured(ScanPolicy policy) {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
        long delay = policy == null ? 0 : policy.getRequestDelayMillis();
        if (delay > 0) {
            try {
                Thread.sleep(delay);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new CancellationException("The scan was cancelled.");
            }
        }
    }
}
