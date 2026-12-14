import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.spec.*;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.modes.G3413CTRBlockCipher;
import org.bouncycastle.crypto.params.*;

public class Crypto
{
    public static final SecureRandom RANDOM = new SecureRandom();
    public static final String[] CIPHERS = {"Кузнечик / CTR", "Магма / CTR"};
    public static final String[] SIGNATURES = {"RSA-PSS / SHA-256", "ГОСТ-2012 / Стрибог-256"};

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public static byte[] random(int size)
    {
        byte[] value = new byte[size];
        RANDOM.nextBytes(value);
        return value;
    }

    public static Path temporary(Path directory, String prefix) throws IOException
    {
        if(Files.getFileStore(directory).supportsFileAttributeView("posix"))
            return Files.createTempFile(directory, prefix, ".part",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        return Files.createTempFile(directory, prefix, ".part");
    }

    public static void generateKeys(Path directory) throws Exception
    {
        if(Files.getFileStore(directory.toAbsolutePath().getParent()).supportsFileAttributeView("posix"))
            Files.createDirectory(directory,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        else
            Files.createDirectory(directory);
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA", "BC");
        rsa.initialize(3072, RANDOM);
        savePair(directory, "receiver", rsa.generateKeyPair());
        savePair(directory, "rsa-sign", rsa.generateKeyPair());
        KeyPairGenerator gost = KeyPairGenerator.getInstance("ECGOST3410-2012", "BC");
        gost.initialize(new ECGenParameterSpec("Tc26-Gost-3410-12-256-paramSetA"), RANDOM);
        savePair(directory, "gost-sign", gost.generateKeyPair());
    }

    private static void savePair(Path directory, String name, KeyPair pair) throws IOException
    {
        Files.write(directory.resolve(name + ".pub"), pair.getPublic().getEncoded(),
                StandardOpenOption.CREATE_NEW);
        Path secret = directory.resolve(name + ".key");
        if(Files.getFileStore(directory).supportsFileAttributeView("posix"))
            Files.createFile(secret,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        else
            Files.createFile(secret);
        Files.write(secret, pair.getPrivate().getEncoded());
    }

    public static Key load(Path file, String algorithm, boolean secret) throws Exception
    {
        if(Files.size(file) > 16384)
            throw new IOException("Слишком большой файл ключа");
        byte[] data = Files.readAllBytes(file);
        KeyFactory factory = KeyFactory.getInstance(algorithm, "BC");
        if(secret)
            return factory.generatePrivate(new PKCS8EncodedKeySpec(data));
        return factory.generatePublic(new X509EncodedKeySpec(data));
    }

    public static String signingName(int algorithm) throws IOException
    {
        if(algorithm == 0)
            return "rsa-sign";
        if(algorithm == 1)
            return "gost-sign";
        throw new IOException("Неизвестный алгоритм подписи");
    }

    public static Key signingKey(Path directory, int algorithm, boolean secret) throws Exception
    {
        String name = signingName(algorithm);
        if(secret)
            name += ".key";
        else
            name += ".pub";
        String type;
        if(algorithm == 0)
            type = "RSA";
        else
            type = "ECGOST3410-2012";
        return load(directory.resolve(name), type, secret);
    }

    public static String fingerprint(Path file) throws Exception
    {
        if(Files.size(file) > 16384)
            throw new IOException("Слишком большой файл ключа");
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file));
        StringBuilder text = new StringBuilder();
        for(byte b : hash)
            text.append(String.format("%02x", b & 255));
        return text.toString();
    }

    public static Signature signature(int algorithm, Key key, boolean signing) throws Exception
    {
        signingName(algorithm);
        String type;
        if(algorithm == 0)
            type = "RSASSA-PSS";
        else
            type = "ECGOST3410-2012-256";
        Signature result = Signature.getInstance(type, "BC");
        if(algorithm == 0)
            result.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32,
                    1));
        if(signing)
            result.initSign((PrivateKey)key, RANDOM);
        else
            result.initVerify((PublicKey)key);
        return result;
    }

    public static byte[] wrap(byte[] data, Key key, boolean encrypt) throws Exception
    {
        Cipher rsa = Cipher.getInstance("RSA/NONE/OAEPPadding", "BC");
        OAEPParameterSpec parameters = new OAEPParameterSpec("SHA-256", "MGF1",
                MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
        rsa.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, key, parameters, RANDOM);
        return rsa.doFinal(data);
    }

    public static G3413CTRBlockCipher stream(int algorithm, byte[] key, byte[] nonce) throws IOException
    {
        if(algorithm < 0 || algorithm > 1 || key.length != 32 || nonce.length != (algorithm == 0 ? 8 : 4))
            throw new IOException("Неверные параметры шифрования");
        BlockCipher engine;
        if(algorithm == 0)
            engine = new GOST3412_2015Engine();
        else
            engine = new Magma();
        G3413CTRBlockCipher cipher = new G3413CTRBlockCipher(engine);
        cipher.init(true, new ParametersWithIV(new KeyParameter(key), nonce));
        return cipher;
    }

    public static class Magma implements BlockCipher
    {
        private final GOST28147Engine engine = new GOST28147Engine();

        public String getAlgorithmName()
        {
            return "Magma";
        }
        public int getBlockSize()
        {
            return 8;
        }
        public void reset()
        {
            engine.reset();
        }

        public void init(boolean encrypt, CipherParameters parameters)
        {
            byte[] key = ((KeyParameter)parameters).getKey().clone();
            for(int i = 0; i < key.length; i += 4)
                reverse(key, i, 4);
            engine.init(encrypt, new ParametersWithSBox(new KeyParameter(key),
                    GOST28147Engine.getSBox("Param-Z")));
            Arrays.fill(key, (byte)0);
        }

        private void reverse(byte[] data, int offset, int length)
        {
            for(int i = 0; i < length / 2; i++){
                byte temp = data[offset + i];
                data[offset + i] = data[offset + length - i - 1];
                data[offset + length - i - 1] = temp;
            }
        }

        public int processBlock(byte[] input, int offset, byte[] output, int outOffset)
        {
            byte[] block = Arrays.copyOfRange(input, offset, offset + 8);
            reverse(block, 0, 8);
            engine.processBlock(block, 0, block, 0);
            reverse(block, 0, 8);
            System.arraycopy(block, 0, output, outOffset, 8);
            return 8;
        }
    }
}
