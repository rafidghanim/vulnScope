package com.vulnscope.repository;

import com.vulnscope.model.FingerprintDefinition;
import java.util.List;

/** Repository boundary for data-driven technology fingerprints. */
public interface FingerprintRepository {
    /** Returns the current immutable fingerprint snapshot. */
    List<FingerprintDefinition> getAll();
    /** Reloads fingerprints from the backing source. */
    void reload();
}
