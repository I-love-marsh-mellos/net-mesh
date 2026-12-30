package com.ilmm.mesh;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Base64;

import static com.ilmm.mesh.MeshUtil.*;

public class ControlPlane {
    private final Path stateFile;
    private final ControlPlaneState state;

    public ControlPlane(Path stateFile) throws Exception {
        this.stateFile = stateFile;

        if (Files.exists(stateFile)) {
            System.out.println("[Control] Loading existing state");
            state = loadJson(stateFile, ControlPlaneState.class);
        } else {
            System.out.println("[Control] Creating new state");
            state = new ControlPlaneState();
            state.signingKeys = serializeKeyPair(generateEd25519KeyPair(), "Ed25519");
            save();
        }
    }

    public void save() throws IOException {
        saveJson(stateFile, state);
    }

    public void enrollNode(String nodeId, PublicKey publicKey, PublicKey dhPublicKey) throws Exception {
        NodeInfo node = new NodeInfo();
        node.nodeId = nodeId;
        node.publicKey = Base64.getEncoder().encodeToString(publicKey.getEncoded());
        node.dhPublicKey = Base64.getEncoder().encodeToString(dhPublicKey.getEncoded());
        state.nodes.add(node);
        save();
    }

    public KeyPair getSigningKeys() throws Exception {
        return deserializeKeyPair(state.signingKeys);
    }

    public PublicKey getSigningPublicKey() throws Exception {
        return getSigningKeys().getPublic();
    }

    public NodeInfo findNode(String nodeId) throws NodeNotFoundException {
        for (NodeInfo node : state.nodes) {
            if (node.nodeId.equals(nodeId)) return node;
        }
        throw new NodeNotFoundException(nodeId);
    }
}