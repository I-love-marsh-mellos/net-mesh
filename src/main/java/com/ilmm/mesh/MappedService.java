package com.ilmm.mesh;

public record MappedService(String serviceId, String bindIp, int bindPort, TransportLayer tl) {}