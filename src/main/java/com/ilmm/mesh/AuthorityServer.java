package com.ilmm.mesh;

import com.google.gson.Gson;
import com.ilmm.mesh.msg.*;
import com.ilmm.tunnel.ArgParser;
import com.ilmm.tunnel.Crypto;

import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

public class AuthorityServer {
    static Gson gson = new Gson();
    private static final List<NodeSession> connections = new CopyOnWriteArrayList<>();

    public static void broadcast(byte type, byte[] data) {
        for (NodeSession connection : connections) {
            if (connection.nodeId == null) continue;
            try {
                connection.sendPacket(type, data);
            } catch (Exception e) {
                connections.remove(connection);
            }
        }
    }

    public static void main(String[] a) throws Exception {
        ArgParser args = new ArgParser(a);

        boolean setup = true;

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

                    System.out.println(accept.isConnected());
                    while (accept.isConnected()) {
                        System.out.println("waiting for packet");

                        Packet packet = nodeSession.awaitPacket();
                        byte type = packet.type();
                        byte[] data = packet.data();

                        System.out.println(Protocol.mapType(type));

                        switch (type) {
                            case Protocol.ENROLL -> {
                                if (setup) {
                                    try {
                                        MsgEnroll enroll = gson.fromJson(new String(data), MsgEnroll.class);

                                        PublicKey identityKey = MeshUtil.decodeEd25519PublicKey(enroll.publicKey);
                                        PublicKey dhKey = MeshUtil.decodeX25519PublicKey(enroll.dhPublicKey);

                                        control.enrollNode(enroll.nodeId, identityKey, dhKey);

                                        System.out.println("[Control] Registered node: " + enroll.nodeId);
                                    } catch (Exception e) {
                                        throw new RuntimeException(e);
                                    }
                                } else {
                                    System.out.println("Rejected new node (setup disabled)");
                                }
                            }

                            case Protocol.AUTH -> {
                                try {
                                    MsgAuth auth = gson.fromJson(new String(data), MsgAuth.class);

                                    NodeInfo nodeInfo = control.findNode(auth.nodeId);
                                    PublicKey nodeIdentityKey = MeshUtil.decodeEd25519PublicKey(nodeInfo.publicKey);

                                    String cpChallenge = MeshUtil.generateChallenge();

                                    MsgAuthChallenge challenge = new MsgAuthChallenge();
                                    KeyPair cpEphemeral = MeshUtil.generateX25519KeyPair();
                                    String cpEphPubB64 = Base64.getEncoder().encodeToString(cpEphemeral.getPublic().getEncoded());

                                    challenge.cpSignature = MeshUtil.sign(
                                            Base64.getDecoder().decode(auth.nodeChallenge),
                                            control.getSigningKeys().getPrivate());

                                    challenge.cpChallenge = cpChallenge;
                                    challenge.cpEphemeralKey = cpEphPubB64;

                                    nodeSession.sendPacket(Protocol.AUTH_CHALLENGE, challenge.getBytes());

                                    Packet authResponse = nodeSession.awaitPacket();
                                    MsgAuthResponse response = gson.fromJson(new String(authResponse.data()), MsgAuthResponse.class);

                                    boolean nodeValid = MeshUtil.verify(
                                            Base64.getDecoder().decode(cpChallenge),
                                            response.nodeSignature,
                                            nodeIdentityKey
                                    );

                                    if (nodeValid) {
                                        System.out.println("[AUTH] Node authenticated: " + auth.nodeId);
                                        nodeSession.sendPacket(Protocol.AUTH_OK, Protocol.EMPTY_PACKET);

                                        KeyFactory kf = KeyFactory.getInstance("X25519");
                                        PublicKey nodeEphPub = kf.generatePublic(
                                                new X509EncodedKeySpec(Base64.getDecoder().decode(auth.nodeEphemeralKey)));

                                        KeyAgreement ka = KeyAgreement.getInstance("X25519");
                                        ka.init(cpEphemeral.getPrivate());
                                        ka.doPhase(nodeEphPub, true);
                                        byte[] sharedSecret = ka.generateSecret();
                                        byte[] keyBytes = MeshUtil.hkdf(sharedSecret,
                                                "cp-node-session".getBytes(StandardCharsets.UTF_8), 32);
                                        SecretKey sessionKey = new SecretKeySpec(keyBytes, "AES");

                                        System.out.println("[AUTH] Session key for " + auth.nodeId
                                                + ": " + Base64.getEncoder().encodeToString(sessionKey.getEncoded()));

                                        Crypto c = new Crypto(Base64.getEncoder().encodeToString(sessionKey.getEncoded()));
                                        nodeSession.setCrypto(c);

                                        nodeSession.nodeId = auth.nodeId;
                                        connections.remove(nodeSession);
                                        connections.add(nodeSession);
                                        broadcast(Protocol.NODE_CONNECTED, auth.nodeId.getBytes(StandardCharsets.UTF_8));
                                    } else {
                                        System.out.println("[AUTH] Node authentication FAILED: " + auth.nodeId);
                                        nodeSession.sendPacket(Protocol.AUTH_FAIL, Protocol.EMPTY_PACKET);
                                        accept.close();
                                    }
                                } catch (Exception e) {
                                    e.printStackTrace();
                                    nodeSession.sendPacket(Protocol.UNKNOWN_NODE, Protocol.EMPTY_PACKET);
                                    accept.close();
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

                            case Protocol.SERVICES -> {
                                System.out.println("Services: " + nodeSession.nodeId + " " + new String(data));
                                nodeSession.services = gson.fromJson(new String(data), MsgServices.class).services;
                            }
                        }
                    }
                } catch (Throwable o) {
                    o.printStackTrace();
                }
            }).start();
        }
    }
}