package com.vulnscope.scanner;

import com.vulnscope.model.Technology;
import com.vulnscope.model.TechnologyType;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Legacy static-HTML detector for generator tags, asset paths, and framework markers. */
public class HtmlTechnologyDetector extends TechnologyDetector {
    public HtmlTechnologyDetector() { super("HTML Fingerprint Detector"); }

    @Override
    public List<Technology> detect(HttpScanData data) {
        String html = data.getBody();
        String lower = html.toLowerCase();
        List<Technology> found = new ArrayList<>();
        Matcher generator = Pattern.compile("(?i)<meta[^>]+name=[\\\"']generator[\\\"'][^>]+content=[\\\"']([^\\\"']+)").matcher(html);
        while (generator.find()) {
            String content = generator.group(1);
            addGenerator(found, content, "WordPress", TechnologyType.CMS);
            addGenerator(found, content, "Drupal", TechnologyType.CMS);
            addGenerator(found, content, "Joomla", TechnologyType.CMS);
        }
        if (lower.contains("/wp-content/") || lower.contains("/wp-includes/")) found.add(new Technology("WordPress", null, TechnologyType.CMS, 75, "WordPress HTML asset path"));
        if (lower.contains("drupal.settings") || lower.contains("sites/default/files")) found.add(new Technology("Drupal", null, TechnologyType.CMS, 75, "Drupal HTML pattern"));
        detectAsset(found, html, "bootstrap(?:[.-](?:min\\.)?)?(\\d+(?:\\.\\d+)+)?(?:\\.min)?\\.(?:css|js)", "Bootstrap", TechnologyType.FRAMEWORK, "Bootstrap asset");
        detectAsset(found, html, "jquery(?:-|\\.)(\\d+(?:\\.\\d+)+)?(?:\\.min)?\\.js", "jQuery", TechnologyType.FRAMEWORK, "jQuery script");
        if (lower.contains("data-reactroot") || lower.contains("react.production.min.js") || lower.contains("__next_data__")) found.add(new Technology("React", null, TechnologyType.FRAMEWORK, 75, "React HTML marker"));
        Matcher angular = Pattern.compile("(?i)ng-version=[\\\"']([0-9.]+)[\\\"']").matcher(html);
        if (angular.find()) found.add(new Technology("Angular", angular.group(1), TechnologyType.FRAMEWORK, 95, "Angular ng-version attribute"));
        return found;
    }

    private void addGenerator(List<Technology> result, String content, String product, TechnologyType type) {
        Matcher matcher = Pattern.compile("(?i)" + Pattern.quote(product) + "(?:\\s+([0-9]+(?:\\.[0-9]+)*))?").matcher(content);
        if (matcher.find()) result.add(new Technology(product, matcher.group(1), type, 95, product + " generator meta tag: " + content));
    }

    private void detectAsset(List<Technology> result, String html, String pattern, String name, TechnologyType type, String evidence) {
        Matcher matcher = Pattern.compile("(?i)" + pattern).matcher(html);
        if (matcher.find()) result.add(new Technology(name, matcher.group(1), type, matcher.group(1) == null ? 75 : 85, evidence + ": " + matcher.group()));
    }
}
