package com.ilmm.mesh;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.function.Function;

public class NodeAgentConfig {
    // NodeId, local service to be exposed to the mesh
    public HashMap<String, LocalService> exposedServices = new HashMap<>();
    // NodeId, services on the mesh that will be accessible from this node
    public HashMap<String, List<MappedService>> mappedServices = new HashMap<>();

    public static Gson gson = new GsonBuilder().setPrettyPrinting().create();

    public static NodeAgentConfig fromFile(File file) throws IOException {
        if (!Files.exists(file.toPath())) Files.writeString(file.toPath(), "{}");
        return gson.fromJson(Files.readString(file.toPath()), NodeAgentConfig.class);
    }

    public static void save(NodeAgentConfig config, File out) throws IOException {
        Files.writeString(out.toPath(), gson.toJson(config));
    }

    public void addMappedService(String nodeId, MappedService mappedService) {
        List<MappedService> list = mappedServices.computeIfAbsent(nodeId, s -> new ArrayList<>());
        if (findMappedService(nodeId, mappedService.serviceId()) != null) return;
        list.add(mappedService);
    }

    public MappedService findMappedService(String nodeId, String serviceId) {
        List<MappedService> list = mappedServices.get(nodeId);
        if (list == null) return null;

        for (MappedService service : list) {
            if (service.serviceId().equals(serviceId)) {
                return service;
            }
        }

        return null;
    }

    public LocalService findExposedService(String serviceId) {
        return exposedServices.get(serviceId);
    }
}