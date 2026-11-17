package com.vulnscope.service;

import com.vulnscope.model.Technology;
import com.vulnscope.model.Vulnerability;
import com.vulnscope.repository.CVERepository;
import com.vulnscope.util.VersionUtil;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Legacy version matcher for {@code cves.json}; current scans use data-driven definitions. */
public class CVEMatcherService {
    private final CVERepository repository;

    public CVEMatcherService(CVERepository repository) { this.repository = repository; }

    public List<Vulnerability> match(List<Technology> technologies) {
        List<Vulnerability> matches = new ArrayList<>();
        for (Technology technology : technologies) {
            if (technology.getVersion() == null || technology.getVersion().isBlank()) continue;
            for (Vulnerability candidate : repository.findByProduct(technology.getName())) {
                if (VersionUtil.matches(technology.getVersion(), candidate.getAffectedVersion())) {
                    matches.add(new Vulnerability(candidate, technology.getVersion()));
                }
            }
        }
        matches.sort(Comparator.comparingDouble(Vulnerability::getCvssScore).reversed());
        return matches;
    }
}
