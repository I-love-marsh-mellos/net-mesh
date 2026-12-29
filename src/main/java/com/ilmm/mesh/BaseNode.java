package com.ilmm.mesh;

import com.ilmm.tunnel.Crypto;
import com.ilmm.tunnel.Tunnel;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;

public class BaseNode {
    private MeshConnectionListener listener = null;
    private String host;
    private int port;
    private DataInputStream in;
    private DataOutputStream out;
    private Socket socket;
    private Crypto crypto = null;

    public BaseNode(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public void connect() {
        while (true) {
            try (Socket socket = new Socket(host, port)) {
                this.socket = socket;
                System.out.println("connected");
                in = new DataInputStream(socket.getInputStream());
                out = new DataOutputStream(socket.getOutputStream());

                if (listener != null) listener.onOpen();
            } catch (Exception e) {
                e.printStackTrace();
                try {
                    if (in != null) in.close();
                    if (out != null) out.close();
                    in = null;
                    out = null;
                    socket = null;
                } catch (IOException ignored) {}
            }

            Tunnel.sleep(1000);
        }
    }

    public void setCrypto(Crypto crypto) {
        this.crypto = crypto;
    }

    public void setServerAddress(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public void setListener(MeshConnectionListener listener) {
        this.listener = listener;
    }

    synchronized void sendPacket(byte type, byte[] data) throws Exception {
        System.out.println("sent " + Protocol.mapType(type));
        if (crypto != null) data = crypto.encrypt(data);
        out.writeByte(type);
        out.writeInt(data.length);
        out.write(data);
        out.flush();
    }

    public synchronized Packet awaitPacket() throws Exception {
        byte type = in.readByte();
        int len = in.readInt();
        byte[] data = in.readNBytes(len);
        if (crypto != null) data = crypto.decrypt(data);
        return new Packet(type, data);
    }

    public void disconnect() throws IOException {
        socket.close();
    }

    public void dispose() {

    }

    public boolean isConnected() {
        return socket.isConnected();
    }
}