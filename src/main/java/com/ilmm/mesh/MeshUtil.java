package com.ilmm.mesh;

import com.google.gson.Gson;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

public class MeshUtil {
    private static final int  CHALLENGE_BYTES = 32;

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

    public static KeyPair generateX25519KeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
        kpg.initialize(new NamedParameterSpec("X25519"));
        return kpg.generateKeyPair();
    }

    public static byte[] hkdf(byte[] ikm, byte[] info, int length) throws Exception {
        byte[] salt = new byte[32];
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);

        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info);
        mac.update((byte) 0x01);
        byte[] okm = mac.doFinal();

        return Arrays.copyOfRange(okm, 0, length);
    }

    public static String generateChallenge() {
        byte[] b = new byte[CHALLENGE_BYTES];
        new SecureRandom().nextBytes(b);
        return Base64.getEncoder().encodeToString(b);
    }

    public static StoredKeyPair serializeKeyPair(KeyPair pair, String algorithm) {
        StoredKeyPair stored = new StoredKeyPair();
        stored.algorithm = algorithm;
        stored.publicKey = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        stored.privateKey = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
        return stored;
    }

    public static KeyPair deserializeKeyPair(StoredKeyPair stored) throws Exception {
        byte[] publicBytes = Base64.getDecoder().decode(stored.publicKey);
        byte[] privateBytes = Base64.getDecoder().decode(stored.privateKey);
        KeyFactory factory = KeyFactory.getInstance(stored.algorithm);
        PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(publicBytes));
        PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(privateBytes));
        return new KeyPair(publicKey, privateKey);
    }

    public static KeyPair generateEd25519KeyPair() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    public static boolean verify(byte[] data, String signatureB64, PublicKey publicKey) throws Exception {
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(publicKey);
        verifier.update(data);
        return verifier.verify(Base64.getDecoder().decode(signatureB64));
    }

    public static String sign(byte[] data, PrivateKey privateKey) throws Exception {
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(privateKey);
        signer.update(data);
        return Base64.getEncoder().encodeToString(signer.sign());
    }
}