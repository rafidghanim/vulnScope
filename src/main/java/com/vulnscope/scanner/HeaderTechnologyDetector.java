package com.vulnscope.scanner;

import com.vulnscope.model.Technology;
import com.vulnscope.model.TechnologyType;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Legacy detector for common {@code Server}, {@code X-Powered-By}, ASP.NET, and Via headers. */
public class HeaderTechnologyDetector extends TechnologyDetector {
    public HeaderTechnologyDetector() { super("HTTP Header Detector"); }

    @Override
    public List<Technology> detect(HttpScanData data) {
        List<Technology> found = new ArrayList<>();
        for (String server : data.headerValues("Server")) {
            addProduct(found, server, "Apache(?: HTTP Server)?", "Apache HTTP Server", TechnologyType.WEB_SERVER, "Server header: " + server);
            addProduct(found, server, "nginx", "nginx", TechnologyType.WEB_SERVER, "Server header: " + server);
            addProduct(found, server, "Microsoft-IIS", "Microsoft IIS", TechnologyType.WEB_SERVER, "Server header: " + server);
            addProduct(found, server, "Apache-Coyote", "Apache Tomcat", TechnologyType.WEB_SERVER, "Server header: " + server);
        }
        for (String powered : data.headerValues("X-Powered-By")) {
            addProduct(found, powered, "PHP", "PHP", TechnologyType.PROGRAMMING_LANGUAGE, "X-Powered-By header: " + powered);
            addProduct(found, powered, "ASP\\.NET", "ASP.NET", TechnologyType.FRAMEWORK, "X-Powered-By header: " + powered);
            addProduct(found, powered, "Express", "Express", TechnologyType.FRAMEWORK, "X-Powered-By header: " + powered);
        }
        String asp = data.firstHeader("X-AspNet-Version");
        if (!asp.isBlank()) found.add(new Technology("ASP.NET", cleanVersion(asp), TechnologyType.FRAMEWORK, 95, "X-AspNet-Version header: " + asp));
        String mvc = data.firstHeader("X-AspNetMvc-Version");
        if (!mvc.isBlank()) found.add(new Technology("ASP.NET MVC", cleanVersion(mvc), TechnologyType.FRAMEWORK, 95, "X-AspNetMvc-Version header: " + mvc));
        String via = data.firstHeader("Via");
        if (via.toLowerCase().contains("varnish")) found.add(new Technology("Varnish", null, TechnologyType.OTHER, 80, "Via header: " + via));
        return found;
    }

    private void addProduct(List<Technology> result, String value, String token, String name, TechnologyType type, String evidence) {
        Matcher matcher = Pattern.compile("(?i)" + token + "(?:[/ ]([0-9]+(?:\\.[0-9A-Za-z-]+)*))?").matcher(value);
        if (matcher.find()) {
            String version = matcher.group(1);
            result.add(new Technology(name, version, type, version == null ? 80 : 95, evidence));
        }
    }

    private String cleanVersion(String value) {
        Matcher matcher = Pattern.compile("([0-9]+(?:\\.[0-9A-Za-z-]+)*)").matcher(value);
        return matcher.find() ? matcher.group(1) : null;
    }
}
