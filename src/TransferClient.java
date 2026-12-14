import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.Timer;
import java.util.TimerTask;
import java.util.function.Consumer;

/** Отправка одного файла по TCP. */
public class TransferClient
{
    /**
     * Подключается к получателю, отправляет файл и читает ответ.
     * @param file исходный файл
     * @param identity папка собственных ключей
     * @param receiver файл открытого ключа получателя
     * @param cipher номер шифра: 0 для Кузнечика, 1 для Магмы
     * @param signing номер подписи: 0 для RSA-PSS, 1 для ГОСТ-2012
     * @param host адрес получателя
     * @param port номер порта
     * @param log обработчик сообщений журнала
     * @throws Exception при ошибке операции с файлами, ключами или соединением
     */
    public static void send(Path file, Path identity, Path receiver, int cipher, int signing,
            String host, int port, Consumer<String> log) throws Exception
    {
        if(cipher < 0 || cipher > 1 || signing < 0 || signing > 1)
            throw new IOException("Неизвестный алгоритм");
        if(!Files.isRegularFile(file))
            throw new IOException("Выберите существующий файл");
        log.accept("Шифрование: " + Crypto.CIPHERS[cipher] + "; подпись: " + Crypto.SIGNATURES[signing]);
        Timer timer = new Timer(true);
        try(Socket socket = new Socket()){
            timer.schedule(new TimerTask(){
                /**
                 * Закрывает соединение по истечении общего времени передачи.
                 */
                public void run()
                {
                    try{
                        socket.close();
                    }
                    catch(IOException e){
                        log.accept(e.getMessage());
                    }
                }
            }, 120000);
            socket.connect(new InetSocketAddress(host, port), 10000);
            socket.setSoTimeout(30000);
            OutputStream out = new BufferedOutputStream(socket.getOutputStream());
            Packet.write(file, out, identity, receiver, cipher, signing);
            socket.shutdownOutput();
            String response = new DataInputStream(socket.getInputStream()).readUTF();
            log.accept("Ответ сервера: " + response);
            if(!response.startsWith("OK: "))
                throw new IOException("Получатель отклонил файл");
        }
        finally{
            timer.cancel();
        }
    }
}
