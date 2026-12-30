package com.ilmm.mesh;

import com.google.gson.Gson;
import com.ilmm.mesh.msg.MsgAuth;
import com.ilmm.mesh.msg.MsgAuthChallenge;
import com.ilmm.mesh.msg.MsgAuthResponse;
import com.ilmm.tunnel.ArgParser;
import com.ilmm.tunnel.Crypto;

import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;

public class NodeClient {
    private static final Gson gson = new Gson();

    public static void main(String[] a) throws Exception {
        ArgParser args = new ArgParser(a);
        File confRoot = new File(args.getFlag("conf"));
        File config = new File(confRoot, "node.json");

        boolean setup = args.hasFlag("setup") || true;

        Node node = new Node(config.toPath(), UUID.randomUUID().toString());

        System.out.println(node.getState());

        if (setup) {
            System.out.println("SETUP MODE ENABLED");
        }

        if (node.getState().serverAddress == null) {
            System.out.println("Server address not set in " + config.getAbsolutePath());
            return;
        }

        BaseNode baseNode = new BaseNode(node.getState().serverAddress, node.getState().serverPort);

        File file = new File(confRoot, "agent.json");
        NodeAgentConfig nodeAgentConfig = NodeAgentConfig.fromFile(file);

        baseNode.setListener(() -> {
            try {
                baseNode.setCrypto(null);

                String key = null;
                if (!node.isEnrolled() && setup) {
                    String s = gson.toJson(node.buildEnroll());
                    baseNode.sendPacket(Protocol.ENROLL, s.getBytes(StandardCharsets.UTF_8));

                    baseNode.sendPacket(Protocol.REQ_PUB_KEY, Protocol.EMPTY_PACKET);

                    Packet packet = baseNode.awaitPacket();
                    if (packet.type() == Protocol.RES_PUB_KEY) {
                        System.out.println("Key Trusted");
                        node.trustControlPlane(MeshUtil.decodeEd25519PublicKey(new String(packet.data())));
                        baseNode.disconnect();
                        return;
                    } else {
                        System.err.println("Could not trust control plane");
                    }
                } else {
                    // Send nodeId and a challenge for the Control Plane to sign
                    String nodeChallenge = MeshUtil.generateChallenge();

                    KeyPair nodeEphemeral = MeshUtil.generateX25519KeyPair();
                    String nodeEphPubB64 = Base64.getEncoder().encodeToString(nodeEphemeral.getPublic().getEncoded());

                    MsgAuth auth = new MsgAuth();
                    auth.nodeId = node.getNodeId();
                    auth.nodeChallenge = nodeChallenge;
                    auth.nodeEphemeralKey = nodeEphPubB64;

                    System.out.println("sending auth");

                    baseNode.sendPacket(Protocol.AUTH, gson.toJson(auth).getBytes(StandardCharsets.UTF_8));
                    System.out.println("sent auth");

                    // Receive Control Plane's challenge and its signature over our challenge
                    Packet p1 = baseNode.awaitPacket();

                    System.out.println("recv auth challenge");

                    if (p1.type() == Protocol.UNKNOWN_NODE && setup) {
                        node.getState().controlPlanePublicKey = null;
                        System.out.println("Server does not recognize this node");
                        return;
                    }

                    System.out.println(p1.type());

                    MsgAuthChallenge challenge = gson.fromJson(new String(p1.data()), MsgAuthChallenge.class);

                    // Verify Control Plane signed the challenge, if this fails, we are talking to an impostor!
                    boolean cpValid = MeshUtil.verify(Base64.getDecoder().decode(nodeChallenge),
                            challenge.cpSignature, node.getControlPlanePublicKey()
                    );

                    if (!cpValid) {
                        System.out.println("[AUTH] Control plane verification FAILED, disconnecting");
                        baseNode.disconnect();
                        return;
                    }
                    System.out.println("[AUTH] Control plane identity verified");

                    // Sign the Control Plane's challenge to prove we hold our private key
                    MsgAuthResponse response = new MsgAuthResponse();
                    response.nodeSignature = MeshUtil.sign(
                            Base64.getDecoder().decode(challenge.cpChallenge),
                            node.getIdentityKeys().getPrivate()
                    );
                    baseNode.sendPacket(Protocol.AUTH_RESPONSE, gson.toJson(response).getBytes(StandardCharsets.UTF_8));

                    // Wait for AUTH_OK or AUTH_FAIL
                    Packet p2 = baseNode.awaitPacket();
                    if (p2.type() != Protocol.AUTH_OK) {
                        System.out.println("[AUTH] Server rejected our identity i disconnecting");
                        baseNode.disconnect();
                        return;
                    }
                    System.out.println("[AUTH] Mutual authentication complete");

                    // Derive shared session key
                    KeyFactory kf = KeyFactory.getInstance("X25519");
                    PublicKey cpEphPub = kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(challenge.cpEphemeralKey)));

                    KeyAgreement ka = KeyAgreement.getInstance("X25519");
                    ka.init(nodeEphemeral.getPrivate());
                    ka.doPhase(cpEphPub, true);
                    byte[] sharedSecret = ka.generateSecret();
                    byte[] keyBytes = MeshUtil.hkdf(sharedSecret, "cp-node-session".getBytes(StandardCharsets.UTF_8), 32);
                    SecretKey sessionKey = new SecretKeySpec(keyBytes, "AES");

                    System.out.println("[AUTH] Session key: " + Base64.getEncoder().encodeToString(sessionKey.getEncoded()));

                    // AUTH_OK, then use sessionKey for everything after this
                    key = Base64.getEncoder().encodeToString(sessionKey.getEncoded());
                }

                if (key == null) {
                    System.err.println("[AUTH] Handshake unsuccessful");
                    return;
                }

                Crypto crypto = new Crypto(key);
                baseNode.setCrypto(crypto); // All messages from this point are securely encrypted

                while (baseNode.isConnected()) {
                    System.out.println("waiting for packet");
                    Packet packet = baseNode.awaitPacket();
                    byte type = packet.type();
                    byte[] data = packet.data();

                    System.out.println("recv " + Protocol.mapType(type));
                }
            } catch (Throwable e) {
                e.printStackTrace();
                throw new Exception(e);
            } finally {
                System.out.println("Disconnected");
            }
        });

        baseNode.connect();
    }
}
