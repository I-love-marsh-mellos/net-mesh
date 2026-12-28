package com.ilmm.mesh;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

public class NodeSession {

    private DataInputStream in;
    private DataOutputStream out;

    public NodeSession(DataInputStream in, DataOutputStream out) {
        this.in = in;
        this.out = out;
    }

    public Packet nextPacket() throws IOException {
        byte type = in.readByte();
        byte[] data = in.readNBytes(in.readInt());
        return new Packet(type, data);
    }
}