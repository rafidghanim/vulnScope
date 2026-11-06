package com.vulnscope.util;

import com.google.gson.TypeAdapter;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.google.gson.stream.JsonWriter;
import java.io.IOException;
import java.net.URI;

/** Serializes URI values as text without reflective access to JDK internals. */
public final class UriAdapter extends TypeAdapter<URI> {
    @Override public void write(JsonWriter out, URI value) throws IOException {
        if (value == null) out.nullValue(); else out.value(value.toString());
    }

    @Override public URI read(JsonReader in) throws IOException {
        if (in.peek() == JsonToken.NULL) { in.nextNull(); return null; }
        String value = in.nextString();
        return value.isBlank() ? null : URI.create(value);
    }
}
