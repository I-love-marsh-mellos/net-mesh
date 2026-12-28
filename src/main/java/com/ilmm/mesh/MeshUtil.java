package com.ilmm.mesh;

import com.google.gson.Gson;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class MeshUtil {
    public static PublicKey decodeEd25519PublicKey(String base64) throws Exception {
        byte[] raw = Base64.getDecoder().decode(base64);
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(raw));
    }

    public static PublicKey decodeX25519PublicKey(String base64) throws Exception {
        byte[] raw = Base64.getDecoder().decode(base64);
        return KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(raw));
    }

    public static <C> C loadJson(Path path, Class<C> c) throws IOException {
        return new Gson().fromJson(Files.readString(path), c);
    }

    public static void saveJson(Path path, Object o) throws IOException {
        Files.writeString(path, new Gson().toJson(o));
    }
}