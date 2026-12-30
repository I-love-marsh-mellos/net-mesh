package com.ilmm.mesh;

import com.ilmm.mesh.msg.MsgEnroll;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import static com.ilmm.mesh.MeshUtil.*;

public class Node {
    private final Path stateFile;
    private final NodeState state;

    private boolean isNew;

    public Node(Path stateFile, String nodeId) throws Exception {
        this.stateFile = stateFile;

        if (Files.exists(stateFile)) {
            System.out.println("[NODE] Loading existing identity");
            state = MeshUtil.loadJson(stateFile, NodeState.class);
            isNew = false;
        } else {
            System.out.println("[NODE] Creating new identity");
            state = new NodeState();
            state.nodeId = nodeId;
            state.identityKeys = serializeKeyPair(generateEd25519KeyPair(), "Ed25519");
            state.dhKeys = serializeKeyPair(generateX25519KeyPair(), "X25519");
            save();
            isNew = true;
        }
    }

    public boolean isNew() {
        return isNew;
    }

    public void save() throws IOException {
        MeshUtil.saveJson(stateFile, state);
    }

    public KeyPair getIdentityKeys() throws Exception {
        return MeshUtil.deserializeKeyPair(state.identityKeys);
    }

    public KeyPair getDhKeys() throws Exception {
        return MeshUtil.deserializeKeyPair(state.dhKeys);
    }

    public String getNodeId() {
        return state.nodeId;
    }

    public String getPublicKeyB64() {
        return state.identityKeys.publicKey;
    }

    public String getDhPublicKeyB64() {
        return state.dhKeys.publicKey;
    }

    public void trustControlPlane(PublicKey publicKey) throws Exception {
        state.controlPlanePublicKey = Base64.getEncoder().encodeToString(publicKey.getEncoded());
        isNew = false;
        save();
    }

    public NodeState getState() {
        return state;
    }

    public boolean isEnrolled() {
        return !isNew;
    }

    public MsgEnroll buildEnroll() {
        MsgEnroll msg = new MsgEnroll();
        msg.nodeId = state.nodeId;
        msg.publicKey = state.identityKeys.publicKey; // Ed25519
        msg.dhPublicKey = state.dhKeys.publicKey; // X25519
        return msg;
    }

    public PublicKey getControlPlanePublicKey() throws NoSuchAlgorithmException, InvalidKeySpecException {
        if (state.controlPlanePublicKey == null) throw new IllegalStateException("Control plane key not trusted yet");
        byte[] raw = Base64.getDecoder().decode(state.controlPlanePublicKey);
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(raw));
    }
}