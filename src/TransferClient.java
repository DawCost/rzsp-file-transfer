import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.function.Consumer;

public class TransferClient
{
    public static void send(Path file, Path identity, Path receiver, int cipher, int signing, String host, int port, Consumer<String> log) throws Exception
    {
        Path temporary = Crypto.temporary(Paths.get(System.getProperty("java.io.tmpdir")), "rzsp-");
        try{
            log.accept("Шифрование: " + Crypto.CIPHERS[cipher] + "; подпись: " + Crypto.SIGNATURES[signing]);
            Packet.create(file, temporary, identity, receiver, cipher, signing);
            sendPacket(temporary, host, port, log);
        }
        finally{
            Files.deleteIfExists(temporary);
        }
    }

    public static void sendPacket(Path packet, String host, int port, Consumer<String> log) throws Exception
    {
        java.util.Timer deadline = new java.util.Timer(true);
        try(Socket socket = new Socket()){
            deadline.schedule(new java.util.TimerTask(){
                public void run()
                {
                    try { socket.close(); } catch(IOException e) { log.accept(e.getMessage()); }
                }
            }, 120000);
            socket.connect(new InetSocketAddress(host, port), 10000);
            socket.setSoTimeout(30000);
            try(InputStream in = new BufferedInputStream(Files.newInputStream(packet))){
                OutputStream out = socket.getOutputStream();
                byte[] buffer = new byte[65536];
                int count;
                while((count = in.read(buffer)) != -1)
                    out.write(buffer, 0, count);
                out.flush();
            }
            socket.shutdownOutput();
            String response = new DataInputStream(socket.getInputStream()).readUTF();
            log.accept("Ответ сервера: " + response);
            if(!response.startsWith("OK: "))
                throw new IOException("Получатель отклонил файл");
        }
        finally { deadline.cancel(); }
    }
}
