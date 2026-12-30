package com.ilmm.mesh;

import com.google.gson.Gson;
import com.ilmm.mesh.msg.*;
import com.ilmm.tunnel.ArgParser;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.util.Base64;
import java.util.concurrent.TimeUnit;

public class AuthorityServer {
    static Gson gson = new Gson();

    public static void main(String[] a) throws Exception {
        ArgParser args = new ArgParser(a);

        String conf = args.getFlag("conf", "data");
        ControlPlane control = new ControlPlane(Paths.get(conf, "control.json"));

        ServerSocket server = new ServerSocket(10500, 0);
        System.out.println("server started");

        while (true) {
            Socket accept = server.accept();
            System.out.println("client connected");
            new Thread(() -> {
                NodeSession nodeSession;

                try (accept; DataInputStream in = new DataInputStream(accept.getInputStream());
                     DataOutputStream out = new DataOutputStream(accept.getOutputStream())) {

                    nodeSession = new NodeSession(in, out);

                    while (accept.isConnected()) {
                        System.out.println("waiting for packet");

                        Packet packet = nodeSession.awaitPacket();
                        byte type = packet.type();
                        byte[] data = packet.data();

                        System.out.println(Protocol.mapType(type));

                        switch (type) {
                            case Protocol.ENROLL -> {
                                try {
                                    MsgEnroll enroll = gson.fromJson(new String(data), MsgEnroll.class);

                                    PublicKey identityKey = MeshUtil.decodeEd25519PublicKey(enroll.publicKey);
                                    PublicKey dhKey = MeshUtil.decodeX25519PublicKey(enroll.dhPublicKey);

                                    control.enrollNode(enroll.nodeId, identityKey, dhKey);

                                    System.out.println("[Control] Registered node: " + enroll.nodeId);
                                } catch (Exception e) {
                                    throw new RuntimeException(e);
                                }
                            }

                            case Protocol.REQ_PUB_KEY -> {
                                try {
                                    byte[] b = Base64.getEncoder().encode(control.getSigningPublicKey().getEncoded());
                                    nodeSession.sendPacket(Protocol.RES_PUB_KEY, b);
                                } catch (Exception e) {
                                    e.printStackTrace();
                                }
                            }
                        }
                    }
                } catch (Throwable o) {
                    o.printStackTrace();
                }
            });
        }
    }
}