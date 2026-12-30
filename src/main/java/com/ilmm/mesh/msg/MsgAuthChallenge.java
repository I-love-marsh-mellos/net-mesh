package com.ilmm.mesh.msg;

import com.google.gson.Gson;

import java.nio.charset.StandardCharsets;

public class MsgAuthChallenge {
    public String cpSignature;
    public String cpChallenge;
    public String cpEphemeralKey;

    public byte[] getBytes() {
        return new Gson().toJson(this).getBytes(StandardCharsets.UTF_8);
    }
}
