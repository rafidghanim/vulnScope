package com.vulnscope.service;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.vulnscope.model.ScanResult;
import com.vulnscope.util.LocalDateTimeAdapter;
import com.vulnscope.util.UriAdapter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.net.URI;

/** Serializes the scan-result model as pretty JSON with explicit time and URI adapters. */
public class JsonReportExporter implements Exportable {
    private final Gson gson = new GsonBuilder()
            .registerTypeAdapter(LocalDateTime.class, new LocalDateTimeAdapter())
            .registerTypeAdapter(URI.class, new UriAdapter())
            .setPrettyPrinting().create();

    @Override
    public void export(ScanResult result, Path output) throws IOException {
        Files.writeString(output, gson.toJson(result), StandardCharsets.UTF_8);
    }
}
