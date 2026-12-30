package com.ilmm.mesh;

public class NodeNotFoundException extends Throwable {
    public NodeNotFoundException(String nodeId) {
        super(nodeId + " not found");
    }
}