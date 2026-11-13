package com.vulnscope.scanner;

import com.vulnscope.model.Technology;
import com.vulnscope.model.TechnologyType;
import java.util.ArrayList;
import java.util.List;

/** Legacy detector that maps cookie names—not values—to probable technologies. */
public class CookieTechnologyDetector extends TechnologyDetector {
    public CookieTechnologyDetector() { super("Cookie Fingerprint Detector"); }

    @Override
    public List<Technology> detect(HttpScanData data) {
        List<Technology> found = new ArrayList<>();
        for (String cookie : data.headerValues("Set-Cookie")) {
            String name = cookie.split("=", 2)[0].trim();
            if (name.equalsIgnoreCase("PHPSESSID")) add(found, "PHP", TechnologyType.PROGRAMMING_LANGUAGE, name);
            else if (name.equalsIgnoreCase("JSESSIONID")) add(found, "Java", TechnologyType.PROGRAMMING_LANGUAGE, name);
            else if (name.equalsIgnoreCase("ASP.NET_SessionId")) add(found, "ASP.NET", TechnologyType.FRAMEWORK, name);
            else if (name.toLowerCase().startsWith("wordpress_logged_in")) add(found, "WordPress", TechnologyType.CMS, name);
        }
        return found;
    }

    private void add(List<Technology> result, String name, TechnologyType type, String cookie) {
        result.add(new Technology(name, null, type, 65, "Cookie fingerprint: " + cookie));
    }
}
