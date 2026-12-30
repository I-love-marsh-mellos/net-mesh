package com.ilmm.mesh;

import java.util.ArrayList;
import java.util.List;

public class ControlPlaneState {
    public List<NodeInfo> nodes = new ArrayList<>();
    public StoredKeyPair signingKeys;
}
