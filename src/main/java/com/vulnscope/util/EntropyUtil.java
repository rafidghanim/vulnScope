package com.vulnscope.util;

import java.util.HashMap;
import java.util.Map;

/** Calculates Shannon entropy as one supporting signal for secret confidence scoring. */
public final class EntropyUtil {
    private EntropyUtil() { }
    public static double shannonEntropy(String value) {
        if (value == null || value.isEmpty()) return 0;
        Map<Integer, Integer> counts = new HashMap<>();
        value.codePoints().forEach(point -> counts.merge(point, 1, Integer::sum));
        double length = value.codePointCount(0, value.length());
        double entropy = 0;
        for (int count : counts.values()) {
            double probability = count / length;
            entropy -= probability * (Math.log(probability) / Math.log(2));
        }
        return entropy;
    }
}
