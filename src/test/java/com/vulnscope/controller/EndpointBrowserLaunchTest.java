package com.vulnscope.controller;

import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EndpointBrowserLaunchTest {

    @Test
    void buildsOsSpecificCommandForHttpAndHttpsOnly() {
        URI httpUri = URI.create("http://127.0.0.1:5000/search?q=test");
        URI httpsUri = URI.create("https://example.local/app");

        assertEquals(List.of("xdg-open", httpUri.toString()), EndpointController.buildBrowserCommand(httpUri, "Linux"));
        assertEquals(List.of("open", httpsUri.toString()), EndpointController.buildBrowserCommand(httpsUri, "Mac OS X"));
        assertEquals(List.of("rundll32", "url.dll,FileProtocolHandler", httpsUri.toString()),
                EndpointController.buildBrowserCommand(httpsUri, "Windows 11"));

        assertTrue(EndpointController.buildBrowserCommand(URI.create("javascript:alert(1)"), "Linux").isEmpty());
        assertTrue(EndpointController.buildBrowserCommand(URI.create("file:///etc/passwd"), "Linux").isEmpty());
        assertTrue(EndpointController.buildBrowserCommand(null, "Linux").isEmpty());
    }

    @Test
    void launchBrowserAsyncReturnsImmediatelyWithoutBlockingCaller() throws Exception {
        long startNanos = System.nanoTime();
        CountDownLatch failed = new CountDownLatch(1);
        Thread t = EndpointController.launchBrowserAsync(List.of("nonexistent-browser-bin-vulnscope"), failed::countDown);
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
        assertTrue(elapsedMillis < 500, "Caller thread must not block on browser launch");
        assertTrue(t.isDaemon());
        assertTrue(failed.await(5, TimeUnit.SECONDS));
    }
}
