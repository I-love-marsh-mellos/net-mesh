package com.ilmm.mesh;

import com.ilmm.tunnel.Crypto;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.util.Set;

public class NodeSession {
    private final DataInputStream in;
    private final DataOutputStream out;
    public String nodeId;
    public Set<ServiceInfo> services;
    private Crypto crypto;
    private final Object writeLock = new Object();
    private final Object readLock = new Object();

    public NodeSession(DataInputStream in, DataOutputStream out) {
        this.in = in;
        this.out = out;
    }

    public void sendPacket(byte type, byte[] data) throws Exception {
        if (crypto != null) data = crypto.encrypt(data);
        synchronized (writeLock) {
            out.writeByte(type);
            out.writeInt(data.length);
            out.write(data);
            out.flush();
        }
    }

    public Packet awaitPacket() throws Exception {
        byte type;
        int len;
        byte[] data;
        synchronized (readLock) {
            type = in.readByte();
            len = in.readInt();
            data = in.readNBytes(len);
        }
        if (crypto != null) data = crypto.decrypt(data);
        return new Packet(type, data);
    }

    public void setCrypto(Crypto crypto) {
        this.crypto = crypto;
    }
}