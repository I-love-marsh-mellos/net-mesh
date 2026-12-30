package com.ilmm.mesh;

public class Protocol {
    public static final byte AUTH = 10;
    public static final byte AUTH_CHALLENGE = 11;
    public static final byte AUTH_RESPONSE = 12;
    public static final byte AUTH_OK = 13;
    public static final byte AUTH_FAIL = 14;
    public static final byte DISCONNECT = 15;
    public static final byte UNKNOWN_NODE = 17;
    public static final byte NODE_CONNECTED = 18;
    public static final byte SERVICES = 19;
    public static final byte ENROLL = 20;

    public static final byte REQ_PUB_KEY = 31;

    public static final byte RES_PUB_KEY = 51;

    public static final byte[] EMPTY_PACKET = new byte[0];

    public static String mapType(byte type) {
        return String.valueOf(type);
    }
}