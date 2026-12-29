package com.ilmm.mesh;

public class NodeState {
    public String nodeId;
    public StoredKeyPair identityKeys;
    public StoredKeyPair dhKeys;
    public String controlPlanePublicKey;

    public String serverAddress = "127.0.0.1";
    public int serverPort = 10500;

    @Override
    public String toString() {
        return "NodeState{" +
                "nodId='" + nodeId + '\'' +
                ", identityKeys=" + identityKeys +
                ", dhKeys=" + dhKeys +
                ", controlPlanePublicKey='" + controlPlanePublicKey + '\'' +
                ", serverAddress='" + serverAddress + '\'' +
                ", serverPort=" + serverPort +
                '}';
    }
}