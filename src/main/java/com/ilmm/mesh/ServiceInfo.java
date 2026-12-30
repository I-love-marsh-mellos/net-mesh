package com.ilmm.mesh;

import java.util.Objects;

public record ServiceInfo(String id, String localIp, int localPort) {
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ServiceInfo that = (ServiceInfo) o;
        return localPort == that.localPort && Objects.equals(id, that.id) && Objects.equals(localIp, that.localIp);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id, localIp, localPort);
    }
}