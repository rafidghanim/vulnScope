package com.vulnscope.util;

import java.util.ArrayList;
import java.util.List;

/** Pre-indexes newline offsets once and locates regex matches with binary search. */
public final class LineIndex {
    private final int[] starts;
    public LineIndex(String content) {
        List<Integer> offsets = new ArrayList<>(); offsets.add(0);
        for (int index = 0; index < content.length(); index++) if (content.charAt(index) == '\n') offsets.add(index + 1);
        starts = offsets.stream().mapToInt(Integer::intValue).toArray();
    }
    /** Returns a one-based line and column for a zero-based character offset. */
    public Position locate(int offset) {
        int low = 0, high = starts.length - 1;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            if (starts[middle] <= offset) low = middle + 1; else high = middle - 1;
        }
        int lineIndex = Math.max(0, high);
        return new Position(lineIndex + 1, offset - starts[lineIndex] + 1);
    }
    /** One-based source position. */
    public record Position(int line, int column) { }
}
