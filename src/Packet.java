import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.Arrays;
import java.util.UUID;
import org.bouncycastle.crypto.modes.G3413CTRBlockCipher;

/** Заголовок передачи и обработка подписанного шифртекста. */
public class Packet
{
    public static final long MAX_SIZE = 1024L * 1024 * 1024;
    public static final long MAGMA_LIMIT = 16L * 1024 * 1024;
    public final int cipher;
    public final int signing;
    public final UUID id;
    public final String name;
    public final long size;
    public final byte[] nonce;
    public final byte[] wrappedKey;

    /**
     * Проверяет поля и создаёт заголовок передачи.
     * @param cipher номер шифра: 0 для Кузнечика, 1 для Магмы
     * @param signing номер подписи: 0 для RSA-PSS, 1 для ГОСТ-2012
     * @param id идентификатор передачи
     * @param name имя файла без расширения
     * @param size размер исходного файла в байтах
     * @param nonce начальное значение счётчика
     * @param wrappedKey сеансовый ключ, зашифрованный RSA-OAEP
     * @throws IOException при ошибке чтения, записи или неверных данных
     */
    private Packet(int cipher, int signing, UUID id, String name, long size, byte[] nonce,
            byte[] wrappedKey) throws IOException
    {
        if(cipher < 0 || cipher > 1 || signing < 0 || signing > 1)
            throw new IOException("Неизвестный алгоритм");
        if(size < 0 || size > (cipher == 0 ? MAX_SIZE : MAGMA_LIMIT))
            throw new IOException("Превышен размер файла: Кузнечик — 1 ГиБ, Магма — 16 МиБ");
        if(name.isEmpty() || name.length() > 200 || name.equals(".") || name.equals(".."))
            throw new IOException("Недопустимое имя файла");
        for(char symbol : name.toCharArray())
            if(symbol < 32 || "\\/:*?\"<>|".indexOf(symbol) >= 0)
                throw new IOException("Недопустимый символ в имени файла");
        if(name.endsWith(".") || name.endsWith(" "))
            throw new IOException("Имя файла заканчивается точкой или пробелом");
        if(nonce.length != (cipher == 0 ? 8 : 4) || wrappedKey.length != 384)
            throw new IOException("Неверная длина nonce или RSA-ключа");
        this.cipher = cipher;
        this.signing = signing;
        this.id = id;
        this.name = name;
        this.size = size;
        this.nonce = nonce;
        this.wrappedKey = wrappedKey;
    }

    /**
     * Записывает поля заголовка в массив байтов.
     * @return байты заголовка
     * @throws IOException при ошибке чтения, записи или неверных данных
     */
    public byte[] encode() throws IOException
    {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeInt(0x525a5331);
        out.writeByte(cipher);
        out.writeByte(signing);
        out.writeLong(id.getMostSignificantBits());
        out.writeLong(id.getLeastSignificantBits());
        out.writeUTF(name);
        out.writeLong(size);
        out.write(nonce);
        out.write(wrappedKey);
        return bytes.toByteArray();
    }

    /**
     * Читает заголовок и проверяет допустимость его полей.
     * @param header байты заголовка
     * @return проверенный заголовок
     * @throws IOException при ошибке чтения, записи или неверных данных
     */
    public static Packet decode(byte[] header) throws IOException
    {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(header));
        if(in.readInt() != 0x525a5331)
            throw new IOException("Неподдерживаемая версия пакета");
        int cipher = in.readUnsignedByte();
        int signing = in.readUnsignedByte();
        UUID id = new UUID(in.readLong(), in.readLong());
        String name = in.readUTF();
        long size = in.readLong();
        byte[] nonce = new byte[cipher == 0 ? 8 : 4];
        in.readFully(nonce);
        byte[] wrapped = new byte[384];
        in.readFully(wrapped);
        if(in.read() != -1)
            throw new IOException("Лишние данные в заголовке");
        return new Packet(cipher, signing, id, name, size, nonce, wrapped);
    }

    /**
     * Шифрует файл в выходной поток и добавляет подпись заголовка и шифртекста.
     * @param file исходный файл
     * @param target поток для записи пакета
     * @param identity папка собственных ключей
     * @param receiver файл открытого ключа получателя
     * @param cipher номер шифра: 0 для Кузнечика, 1 для Магмы
     * @param signing номер подписи: 0 для RSA-PSS, 1 для ГОСТ-2012
     * @throws Exception при ошибке операции с файлами, ключами или соединением
     */
    public static void write(Path file, OutputStream target, Path identity, Path receiver, int cipher,
            int signing) throws Exception
    {
        byte[] key = Crypto.random(32);
        try{
            String name = file.getFileName().toString();
            long size = Files.size(file);
            byte[] nonce = Crypto.random(cipher == 0 ? 8 : 4);
            Key receiverKey = Crypto.load(receiver, "RSA", false);
            byte[] wrappedKey = Crypto.wrap(key, receiverKey, true);
            Packet header = new Packet(cipher, signing, UUID.randomUUID(), name, size, nonce,
                    wrappedKey);
            byte[] encoded = header.encode();
            Key senderKey = Crypto.signingKey(identity, signing, true);
            Signature signature = Crypto.signature(signing, senderKey, true);
            signature.update(encoded);
            G3413CTRBlockCipher stream = Crypto.stream(cipher, key, header.nonce);
            DataOutputStream out = new DataOutputStream(target);
            try(InputStream in = new BufferedInputStream(Files.newInputStream(file))){
                out.writeInt(encoded.length);
                out.write(encoded);
                byte[] buffer = new byte[65536];
                long remaining = header.size;
                while(remaining > 0){
                    int count = in.read(buffer, 0, (int)Math.min(buffer.length, remaining));
                    if(count < 0)
                        throw new EOFException("Файл изменился во время чтения");
                    stream.processBytes(buffer, 0, count, buffer, 0);
                    signature.update(buffer, 0, count);
                    out.write(buffer, 0, count);
                    remaining -= count;
                }
                if(in.read() != -1)
                    throw new IOException("Файл изменился во время чтения");
                byte[] value = signature.sign();
                out.writeInt(value.length);
                out.write(value);
                out.flush();
            }
        }
        finally{
            Arrays.fill(key, (byte)0);
        }
    }

    /**
     * Проверяет подпись, расшифровывает файл и публикует его в отдельной папке передачи.
     * @param source поток с пакетом
     * @param directory папка для файлов
     * @param identity папка собственных ключей
     * @param trusted папка доверенных открытых ключей отправителя
     * @return путь сохранённого файла
     * @throws Exception при ошибке операции с файлами, ключами или соединением
     */
    public static Path receive(InputStream source, Path directory, Path identity,
            Path trusted) throws Exception
    {
        DataInputStream in = new DataInputStream(source);
        int length = in.readInt();
        if(length < 40 || length > 2048)
            throw new IOException("Неверный размер заголовка");
        byte[] encoded = new byte[length];
        in.readFully(encoded);
        Packet header = decode(encoded);
        Key senderKey = Crypto.signingKey(trusted, header.signing, false);
        Signature signature = Crypto.signature(header.signing, senderKey, false);
        signature.update(encoded);
        Path encrypted = Crypto.temporary(directory, ".cipher-");
        Path folder = directory.resolve(header.id.toString());
        Path plain = null;
        boolean created = false;
        boolean saved = false;
        try{
            try(OutputStream out = new BufferedOutputStream(Files.newOutputStream(encrypted))){
                byte[] buffer = new byte[65536];
                long remaining = header.size;
                while(remaining > 0){
                    int count = in.read(buffer, 0, (int)Math.min(buffer.length, remaining));
                    if(count < 0)
                        throw new EOFException("Передача оборвалась");
                    signature.update(buffer, 0, count);
                    out.write(buffer, 0, count);
                    remaining -= count;
                }
            }
            int signatureSize = in.readInt();
            if(signatureSize != (header.signing == 0 ? 384 : 64))
                throw new IOException("Неверная длина подписи");
            byte[] value = new byte[signatureSize];
            in.readFully(value);
            if(!signature.verify(value))
                throw new SignatureException("Подпись не прошла проверку: файл отклонён");
            if(in.read() != -1)
                throw new IOException("Лишние данные после подписи");
            Key receiverKey = Crypto.load(identity.resolve("receiver.key"), "RSA", true);
            byte[] key = Crypto.wrap(header.wrappedKey, receiverKey, false);
            try{
                G3413CTRBlockCipher stream = Crypto.stream(header.cipher, key, header.nonce);
                Files.createDirectory(folder);
                created = true;
                plain = Crypto.temporary(folder, ".plain-");
                try(InputStream ciphertext = new BufferedInputStream(Files.newInputStream(encrypted));
                        OutputStream out = new BufferedOutputStream(Files.newOutputStream(plain))){
                    byte[] buffer = new byte[65536];
                    int count;
                    while((count = ciphertext.read(buffer)) != -1){
                        stream.processBytes(buffer, 0, count, buffer, 0);
                        out.write(buffer, 0, count);
                    }
                }
                Path result = folder.resolve(header.name);
                Files.move(plain, result, StandardCopyOption.ATOMIC_MOVE);
                saved = true;
                return result;
            }
            finally{
                Arrays.fill(key, (byte)0);
            }
        }
        finally{
            Files.deleteIfExists(encrypted);
            if(!saved && plain != null)
                Files.deleteIfExists(plain);
            if(!saved && created)
                Files.deleteIfExists(folder);
        }
    }
}
