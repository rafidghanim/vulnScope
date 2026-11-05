package com.vulnscope.model;

import com.google.gson.annotations.SerializedName;

/** Access level under which an endpoint or finding was observed. */
public enum AccessContext {
    @SerializedName(value = "GUEST", alternate = {"ANONYMOUS"})
    GUEST,
    AUTHENTICATED
}
