package com.vulnscope.scanner;

import com.vulnscope.model.ContentSource;
import com.vulnscope.model.PatternMatch;
import java.util.List;

/** Strategy for extracting ephemeral pattern matches from already-fetched textual content. */
public interface ContentPatternMatcher {
    /** Scans one content item; returned raw matches must be sanitized before persistence. */
    List<PatternMatch> scan(String content, ContentSource source);
}
