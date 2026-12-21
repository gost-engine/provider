/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.rssys.gost.api.Cipher;
import org.rssys.gost.api.CmacApi;
import org.rssys.gost.api.Digest;
import org.rssys.gost.api.KeyAgreement;
import org.rssys.gost.api.KeyExport;
import org.rssys.gost.api.KeyGenerator;
import org.rssys.gost.api.KeyPair;
import org.rssys.gost.api.MgmCipher;
import org.rssys.gost.api.Signature;
import org.rssys.gost.cipher.Kuznyechik;
import org.rssys.gost.cipher.ParametersWithIV;
import org.rssys.gost.cipher.SymmetricKey;
import org.rssys.gost.cipher.mode.CtrAcpkmMode;
import org.rssys.gost.digest.Streebog256;
import org.rssys.gost.digest.Streebog512;
import org.rssys.gost.jca.spec.GostDerCodec;
import org.rssys.gost.kdf.KdfTreeGostR3411_2012_256;
import org.rssys.gost.kdf.Pbkdf2Streebog;
import org.rssys.gost.mac.Hmac;
import org.rssys.gost.signature.ECParameters;
import org.rssys.gost.signature.PrivateKeyParameters;
import org.rssys.gost.signature.PublicKeyParameters;
import org.rssys.gost.util.AuthenticationException;

/**
 * Line-oriented stdin/stdout harness wrapping red-stars-systems/crypto-gost
 * (crypto-gost-core) for cross-testing against gost-provider's OpenSSL EVP API.
 *
 * <p>All binary arguments and results are lowercase hexadecimal; an empty byte
 * array is encoded as "-".
 *
 * <p>Responses:
 * <ul>
 *   <li>{@code OK} or {@code OK <token> [...]}</li>
 *   <li>{@code BADTAG} (authentication/MAC verification failure)</li>
 *   <li>{@code ERR <message>}</li>
 * </ul>
 *
 * <p>Pass {@code --self-test} to run a quick internal sanity check without stdin.
 */
public final class CrossCryptoGost {

    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final int MGM_ICN_LEN = 16;
    private static final int MGM_TAG_LEN = 16;
    private static final int ACPKM_OMAC_TAG_LEN = 16;

    private CrossCryptoGost() {}

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "--self-test".equals(args[0])) {
            runSelfTest();
            return;
        }

        BufferedReader in =
                new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintWriter out = new PrintWriter(System.out, true, StandardCharsets.UTF_8);

        String line;
        while ((line = in.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty()) {
                continue;
            }
            String[] tok = line.split("\\s+");
            String cmd = tok[0];
            if ("QUIT".equals(cmd)) {
                out.println("OK");
                out.flush();
                break;
            }
            try {
                String resp = dispatch(cmd, tok);
                out.println(resp);
            } catch (AuthenticationException e) {
                out.println("BADTAG");
            } catch (Exception e) {
                String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                out.println("ERR " + msg.replace('\n', ' ').replace('\r', ' '));
            }
            out.flush();
        }
    }

    private static String dispatch(String cmd, String[] tok) throws AuthenticationException {
        return switch (cmd) {
            case "STREEBOG256" -> {
                requireArgs(tok, 2);
                yield ok(Digest.digest256(fromHex(tok[1])));
            }
            case "STREEBOG512" -> {
                requireArgs(tok, 2);
                yield ok(Digest.digest512(fromHex(tok[1])));
            }
            case "HMAC256" -> {
                requireArgs(tok, 3);
                yield ok(computeHmac(true, fromHex(tok[1]), fromHex(tok[2])));
            }
            case "HMAC512" -> {
                requireArgs(tok, 3);
                yield ok(computeHmac(false, fromHex(tok[1]), fromHex(tok[2])));
            }
            case "CMAC" -> {
                requireArgs(tok, 3);
                yield ok(CmacApi.cmac(fromHex(tok[2]), new SymmetricKey(fromHex(tok[1]))));
            }
            case "KUZ_ECB_ENC" -> {
                requireArgs(tok, 3);
                yield ok(kuznyechikEcb(true, fromHex(tok[1]), fromHex(tok[2])));
            }
            case "KUZ_ECB_DEC" -> {
                requireArgs(tok, 3);
                yield ok(kuznyechikEcb(false, fromHex(tok[1]), fromHex(tok[2])));
            }
            case "KUZ_CBC_ENC" -> {
                requireArgs(tok, 4);
                yield ok(
                        Cipher.encrypt(
                                fromHex(tok[3]),
                                new SymmetricKey(fromHex(tok[1])),
                                fromHex(tok[2]),
                                Cipher.Mode.CBC,
                                Cipher.Padding.NONE));
            }
            case "KUZ_CBC_DEC" -> {
                requireArgs(tok, 4);
                yield ok(
                        Cipher.decrypt(
                                fromHex(tok[3]),
                                new SymmetricKey(fromHex(tok[1])),
                                fromHex(tok[2]),
                                Cipher.Mode.CBC,
                                Cipher.Padding.NONE));
            }
            case "KUZ_CFB_ENC" -> {
                requireArgs(tok, 4);
                yield ok(
                        Cipher.encrypt(
                                fromHex(tok[3]),
                                new SymmetricKey(fromHex(tok[1])),
                                fromHex(tok[2]),
                                Cipher.Mode.CFB));
            }
            case "KUZ_CFB_DEC" -> {
                requireArgs(tok, 4);
                yield ok(
                        Cipher.decrypt(
                                fromHex(tok[3]),
                                new SymmetricKey(fromHex(tok[1])),
                                fromHex(tok[2]),
                                Cipher.Mode.CFB));
            }
            case "KUZ_CTR" -> {
                requireArgs(tok, 4);
                yield ok(
                        Cipher.encrypt(
                                fromHex(tok[3]),
                                new SymmetricKey(fromHex(tok[1])),
                                fromHex(tok[2]),
                                Cipher.Mode.CTR));
            }
            case "KUZ_OFB" -> {
                requireArgs(tok, 4);
                yield ok(
                        Cipher.encrypt(
                                fromHex(tok[3]),
                                new SymmetricKey(fromHex(tok[1])),
                                fromHex(tok[2]),
                                Cipher.Mode.OFB));
            }
            case "KUZ_MGM_ENC" -> {
                requireArgs(tok, 5);
                byte[] packet =
                        MgmCipher.sealWithIcn(
                                fromHex(tok[4]),
                                new SymmetricKey(fromHex(tok[1])),
                                fromHex(tok[2]),
                                fromHex(tok[3]));
                // sealWithIcn returns ICN(16) || ciphertext || tag(16); return ct || tag.
                yield ok(Arrays.copyOfRange(packet, MGM_ICN_LEN, packet.length));
            }
            case "KUZ_MGM_DEC" -> {
                requireArgs(tok, 5);
                byte[] icn = fromHex(tok[2]);
                byte[] ctAndTag = fromHex(tok[4]);
                byte[] packet = concat(icn, ctAndTag);
                yield ok(
                        MgmCipher.open(
                                packet, new SymmetricKey(fromHex(tok[1])), fromHex(tok[3])));
            }
            case "KUZ_CTR_ACPKM" -> {
                requireArgs(tok, 5);
                yield ok(
                        ctrAcpkm(
                                fromHex(tok[1]),
                                fromHex(tok[2]),
                                Integer.parseInt(tok[3]),
                                fromHex(tok[4])));
            }
            case "KUZ_CTR_ACPKM_OMAC_ENC" -> {
                requireArgs(tok, 5);
                yield ok(
                        ctrAcpkmOmacEncrypt(
                                fromHex(tok[1]),
                                fromHex(tok[2]),
                                Integer.parseInt(tok[3]),
                                fromHex(tok[4])));
            }
            case "KUZ_CTR_ACPKM_OMAC_DEC" -> {
                requireArgs(tok, 5);
                yield ok(
                        ctrAcpkmOmacDecrypt(
                                fromHex(tok[1]),
                                fromHex(tok[2]),
                                Integer.parseInt(tok[3]),
                                fromHex(tok[4])));
            }
            case "KEYGEN" -> {
                requireArgs(tok, 2);
                ECParameters params = curveByName(tok[1]);
                KeyPair pair = KeyGenerator.generateKeyPair(params);
                byte[] spki = GostDerCodec.encodePublicKey(pair.getPublic());
                byte[] pkcs8 = GostDerCodec.encodePrivateKey(pair.getPrivate());
                pair.getPrivate().destroy();
                yield "OK " + toHex(spki) + " " + toHex(pkcs8);
            }
            case "SIGN" -> {
                requireArgs(tok, 3);
                PrivateKeyParameters priv = GostDerCodec.decodePrivateKey(fromHex(tok[1]));
                try {
                    yield ok(Signature.sign(fromHex(tok[2]), priv));
                } finally {
                    priv.destroy();
                }
            }
            case "VERIFY" -> {
                requireArgs(tok, 4);
                PublicKeyParameters pub = GostDerCodec.decodePublicKey(fromHex(tok[1]));
                boolean valid = Signature.verify(fromHex(tok[2]), fromHex(tok[3]), pub);
                yield valid ? "OK VALID" : "OK INVALID";
            }
            case "ECDH_RAW" -> {
                requireArgs(tok, 3);
                PrivateKeyParameters priv = GostDerCodec.decodePrivateKey(fromHex(tok[1]));
                PublicKeyParameters pub = GostDerCodec.decodePublicKey(fromHex(tok[2]));
                try {
                    yield ok(KeyAgreement.computeSharedSecret(priv, pub));
                } finally {
                    priv.destroy();
                }
            }
            case "VKO256" -> {
                requireArgs(tok, 4);
                PrivateKeyParameters priv = GostDerCodec.decodePrivateKey(fromHex(tok[1]));
                PublicKeyParameters pub = GostDerCodec.decodePublicKey(fromHex(tok[2]));
                // RFC 7836 §4.3: UKM octets represent an integer in little-endian order.
                BigInteger ukm = leBytesToBigInteger(fromHex(tok[3]));
                try {
                    yield ok(KeyAgreement.vkoGostR3410_2012_256(priv, pub, ukm));
                } finally {
                    priv.destroy();
                }
            }
            case "VKO512" -> {
                requireArgs(tok, 4);
                PrivateKeyParameters priv = GostDerCodec.decodePrivateKey(fromHex(tok[1]));
                PublicKeyParameters pub = GostDerCodec.decodePublicKey(fromHex(tok[2]));
                BigInteger ukm = leBytesToBigInteger(fromHex(tok[3]));
                try {
                    yield ok(KeyAgreement.vkoGostR3410_2012_512(priv, pub, ukm));
                } finally {
                    priv.destroy();
                }
            }
            case "KEXP15" -> {
                requireArgs(tok, 5);
                yield ok(
                        KeyExport.kExp15(
                                fromHex(tok[4]),
                                new SymmetricKey(fromHex(tok[1])),
                                new SymmetricKey(fromHex(tok[2])),
                                fromHex(tok[3])));
            }
            case "KIMP15" -> {
                requireArgs(tok, 5);
                yield ok(
                        KeyExport.kImp15(
                                fromHex(tok[4]),
                                new SymmetricKey(fromHex(tok[1])),
                                new SymmetricKey(fromHex(tok[2])),
                                fromHex(tok[3])));
            }
            case "KDF_TREE" -> {
                requireArgs(tok, 6);
                yield ok(
                        KdfTreeGostR3411_2012_256.generate(
                                fromHex(tok[1]),
                                fromHex(tok[2]),
                                fromHex(tok[3]),
                                Integer.parseInt(tok[4]),
                                Integer.parseInt(tok[5])));
            }
            case "PBKDF2_256" -> {
                requireArgs(tok, 5);
                Hmac hmac = new Hmac(new Streebog256());
                try {
                    hmac.init(fromHex(tok[1]));
                    yield ok(
                            Pbkdf2Streebog.generate(
                                    hmac,
                                    fromHex(tok[2]),
                                    Integer.parseInt(tok[3]),
                                    Integer.parseInt(tok[4])));
                } finally {
                    hmac.destroy();
                }
            }
            case "PBKDF2_512" -> {
                requireArgs(tok, 5);
                yield ok(
                        Pbkdf2Streebog.generate(
                                fromHex(tok[1]),
                                fromHex(tok[2]),
                                Integer.parseInt(tok[3]),
                                Integer.parseInt(tok[4])));
            }
            default -> "ERR unknown command: " + cmd;
        };
    }

    private static byte[] computeHmac(boolean bits256, byte[] key, byte[] data) {
        Hmac hmac = new Hmac(bits256 ? new Streebog256() : new Streebog512());
        try {
            hmac.init(key);
            hmac.update(data, 0, data.length);
            byte[] out = new byte[hmac.getMacSize()];
            hmac.doFinal(out, 0);
            return out;
        } finally {
            hmac.destroy();
        }
    }

    private static byte[] kuznyechikEcb(boolean encrypt, byte[] key, byte[] data) {
        if (data.length % Kuznyechik.BLOCK_SIZE != 0) {
            throw new IllegalArgumentException("ECB input must be a multiple of 16 bytes");
        }
        Kuznyechik cipher = new Kuznyechik();
        cipher.init(encrypt, new SymmetricKey(key));
        byte[] out = new byte[data.length];
        for (int off = 0; off < data.length; off += Kuznyechik.BLOCK_SIZE) {
            cipher.processBlock(data, off, out, off);
        }
        return out;
    }

    private static byte[] ctrAcpkm(byte[] key, byte[] iv8, int sectionSize, byte[] data) {
        CtrAcpkmMode mode = new CtrAcpkmMode(new Kuznyechik(), false, sectionSize);
        try {
            mode.init(true, new ParametersWithIV(new SymmetricKey(key), iv8));
            byte[] out = new byte[data.length];
            mode.processBytes(data, 0, data.length, out, 0);
            return out;
        } finally {
            mode.destroy();
        }
    }

    private static byte[] ctrAcpkmOmacEncrypt(
            byte[] key, byte[] ukm16, int sectionSize, byte[] plaintext) {
        CtrAcpkmMode mode = new CtrAcpkmMode(new Kuznyechik(), true, sectionSize);
        try {
            mode.init(true, new ParametersWithIV(new SymmetricKey(key), ukm16));
            byte[] ct = new byte[plaintext.length];
            mode.processBytes(plaintext, 0, plaintext.length, ct, 0);
            byte[] tag = mode.finishEncryption();
            return concat(ct, tag);
        } finally {
            mode.destroy();
        }
    }

    private static byte[] ctrAcpkmOmacDecrypt(
            byte[] key, byte[] ukm16, int sectionSize, byte[] ctAndTag)
            throws AuthenticationException {
        if (ctAndTag.length < ACPKM_OMAC_TAG_LEN) {
            throw new IllegalArgumentException("ciphertext+tag too short");
        }
        int ctLen = ctAndTag.length - ACPKM_OMAC_TAG_LEN;
        byte[] ct = Arrays.copyOfRange(ctAndTag, 0, ctLen);
        byte[] tag = Arrays.copyOfRange(ctAndTag, ctLen, ctAndTag.length);
        CtrAcpkmMode mode = new CtrAcpkmMode(new Kuznyechik(), true, sectionSize);
        try {
            mode.init(false, new ParametersWithIV(new SymmetricKey(key), ukm16));
            byte[] pt = new byte[ctLen];
            mode.processBytes(ct, 0, ctLen, pt, 0);
            mode.verifyEncryptedTag(tag);
            return pt;
        } finally {
            mode.destroy();
        }
    }

    private static ECParameters curveByName(String name) {
        return switch (name) {
            case "cryptoProA" -> ECParameters.cryptoProA();
            case "cryptoProB" -> ECParameters.cryptoProB();
            case "cryptoProC" -> ECParameters.cryptoProC();
            case "tc26a256" -> ECParameters.tc26a256();
            case "tc26a512" -> ECParameters.tc26a512();
            case "tc26b512" -> ECParameters.tc26b512();
            case "tc26c512" -> ECParameters.tc26c512();
            default -> throw new IllegalArgumentException("unknown curve: " + name);
        };
    }

    private static BigInteger leBytesToBigInteger(byte[] le) {
        byte[] be = new byte[le.length];
        for (int i = 0; i < le.length; i++) {
            be[i] = le[le.length - 1 - i];
        }
        return new BigInteger(1, be);
    }

    private static void requireArgs(String[] tok, int expected) {
        if (tok.length != expected) {
            throw new IllegalArgumentException(
                    tok[0] + ": expected " + expected + " tokens, got " + tok.length);
        }
    }

    private static String ok(byte[] data) {
        return "OK " + toHex(data);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static byte[] fromHex(String s) {
        if ("-".equals(s)) {
            return new byte[0];
        }
        if ((s.length() & 1) != 0) {
            throw new IllegalArgumentException("odd hex length: " + s.length());
        }
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(s.charAt(2 * i), 16);
            int lo = Character.digit(s.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("invalid hex string");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String toHex(byte[] data) {
        if (data.length == 0) {
            return "-";
        }
        char[] chars = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xFF;
            chars[2 * i] = HEX[v >>> 4];
            chars[2 * i + 1] = HEX[v & 0x0F];
        }
        return new String(chars);
    }

    private static void runSelfTest() throws Exception {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) i;
        }
        byte[] iv16 = new byte[16];
        byte[] iv8 = new byte[8];
        byte[] msg = "cross-crypto-gost self-test".getBytes(StandardCharsets.UTF_8);
        byte[] block = Arrays.copyOf(msg, 32);

        String[] checks = {
            "STREEBOG256 -",
            "STREEBOG512 -",
            "HMAC256 " + toHex(key) + " " + toHex(msg),
            "HMAC512 - " + toHex(msg),
            "CMAC " + toHex(key) + " " + toHex(msg),
            "KUZ_ECB_ENC " + toHex(key) + " " + toHex(block),
            "KUZ_CBC_ENC " + toHex(key) + " " + toHex(iv16) + " " + toHex(block),
            "KUZ_CFB_ENC " + toHex(key) + " " + toHex(iv16) + " " + toHex(msg),
            "KUZ_CTR " + toHex(key) + " " + toHex(iv8) + " " + toHex(msg),
            "KUZ_OFB " + toHex(key) + " " + toHex(iv16) + " " + toHex(msg),
            "KUZ_MGM_ENC " + toHex(key) + " " + toHex(iv16) + " " + toHex(iv8) + " " + toHex(msg),
            "KUZ_CTR_ACPKM " + toHex(key) + " " + toHex(iv8) + " 32 " + toHex(new byte[100]),
            "KUZ_CTR_ACPKM_OMAC_ENC " + toHex(key) + " " + toHex(iv16) + " 262144 " + toHex(msg),
            "KEXP15 " + toHex(key) + " " + toHex(key) + " " + toHex(iv8) + " " + toHex(block),
            "KDF_TREE " + toHex(key) + " " + toHex(iv8) + " " + toHex(iv8) + " 2 32",
            "PBKDF2_256 " + toHex(msg) + " " + toHex(iv8) + " 2 32",
            "PBKDF2_512 " + toHex(msg) + " " + toHex(iv8) + " 2 64",
        };
        for (String line : checks) {
            String[] tok = line.split("\\s+");
            String resp = dispatch(tok[0], tok);
            if (!resp.startsWith("OK ")) {
                throw new AssertionError(tok[0] + " failed: " + resp);
            }
        }
        for (String curve :
                new String[] {
                    "cryptoProA",
                    "cryptoProB",
                    "cryptoProC",
                    "tc26a256",
                    "tc26a512",
                    "tc26b512",
                    "tc26c512"
                }) {
            String[] kp1 = dispatch("KEYGEN", new String[] {"KEYGEN", curve}).split("\\s+");
            String[] kp2 = dispatch("KEYGEN", new String[] {"KEYGEN", curve}).split("\\s+");
            String sigResp = dispatch("SIGN", new String[] {"SIGN", kp1[2], toHex(msg)});
            String verResp =
                    dispatch(
                            "VERIFY",
                            new String[] {"VERIFY", kp1[1], toHex(msg), sigResp.substring(3)});
            if (!"OK VALID".equals(verResp)) {
                throw new AssertionError("VERIFY failed on " + curve + ": " + verResp);
            }
            String s1 = dispatch("ECDH_RAW", new String[] {"ECDH_RAW", kp1[2], kp2[1]});
            String s2 = dispatch("ECDH_RAW", new String[] {"ECDH_RAW", kp2[2], kp1[1]});
            if (!s1.equals(s2)) {
                throw new AssertionError("ECDH_RAW mismatch on " + curve);
            }
            String v1 =
                    dispatch(
                            "VKO256",
                            new String[] {"VKO256", kp1[2], kp2[1], "0102030405060708"});
            String v2 =
                    dispatch(
                            "VKO256",
                            new String[] {"VKO256", kp2[2], kp1[1], "0102030405060708"});
            if (!v1.equals(v2)) {
                throw new AssertionError("VKO256 mismatch on " + curve);
            }
        }
        System.out.println("CrossCryptoGost self-test: PASS");
    }
}
