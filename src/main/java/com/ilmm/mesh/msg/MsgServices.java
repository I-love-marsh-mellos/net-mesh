package com.ilmm.mesh.msg;

import com.google.gson.Gson;
import com.ilmm.mesh.ServiceInfo;

import java.nio.charset.StandardCharsets;
import java.util.Set;

public class MsgServices {
    public Set<ServiceInfo> services;

    public byte[] getBytes() {
        return new Gson().toJson(this).getBytes(StandardCharsets.UTF_8);
    }
}