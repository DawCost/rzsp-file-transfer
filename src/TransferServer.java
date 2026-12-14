import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.function.Consumer;

/** Последовательный приём файлов по TCP. */
public class TransferServer implements AutoCloseable
{
    private final ServerSocket server;
    private final Path directory;
    private final Path identity;
    private final Path trusted;
    private final Consumer<String> log;
    private volatile Socket active;

    /**
     * Проверяет папку приёма и открывает порт.
     * @param address адрес прослушивания
     * @param port номер порта
     * @param directory папка для файлов
     * @param identity папка собственных ключей
     * @param trusted папка доверенных открытых ключей отправителя
     * @param log обработчик сообщений журнала
     * @throws Exception при ошибке операции с файлами, ключами или соединением
     */
    public TransferServer(String address, int port, Path directory, Path identity, Path trusted,
            Consumer<String> log) throws Exception
    {
        if(!Files.isDirectory(directory))
            throw new IOException("Папка приёма не существует");
        this.directory = directory;
        this.identity = identity;
        this.trusted = trusted;
        this.log = log;
        server = new ServerSocket();
        try{
            server.bind(new InetSocketAddress(address, port));
        }
        catch(IOException e){
            server.close();
            throw e;
        }
    }

    /**
     * Возвращает порт, занятый сервером.
     * @return номер порта
     */
    public int port()
    {
        return server.getLocalPort();
    }

    /**
     * Принимает соединения до закрытия сервера.
     * @throws Exception при ошибке операции с файлами, ключами или соединением
     */
    public void run() throws Exception
    {
        Crypto.load(identity.resolve("receiver.key"), "RSA", true);
        Crypto.signingKey(trusted, 0, false);
        Crypto.signingKey(trusted, 1, false);
        log.accept("Приём включён: " + server.getLocalSocketAddress());
        while(!server.isClosed()){
            try(Socket client = server.accept()){
                active = client;
                if(server.isClosed())
                    break;
                client.setSoTimeout(30000);
                serve(client);
            }
            catch(IOException e){
                if(!server.isClosed())
                    log.accept("Ошибка соединения: " + e.getMessage());
            }
            finally{
                active = null;
            }
        }
        log.accept("Приём остановлен");
    }

    /**
     * Принимает один файл и отправляет результат проверки клиенту.
     * @param client текущее соединение
     */
    private void serve(Socket client)
    {
        java.util.Timer deadline = new java.util.Timer(true);
        deadline.schedule(new java.util.TimerTask(){
            /**
             * Закрывает соединение по истечении общего времени передачи.
             */
            public void run()
            {
                try{
                    client.close();
                }
                catch(IOException e){
                    log.accept(e.getMessage());
                }
            }
        }, 120000);
        try{
            Path result = Packet.receive(new BufferedInputStream(client.getInputStream()), directory,
                    identity, trusted);
            log.accept("Проверено и сохранено: " + result);
            DataOutputStream out = new DataOutputStream(client.getOutputStream());
            out.writeUTF("OK: " + result.getFileName());
            out.flush();
        }
        catch(Exception e){
            log.accept("Отклонено: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            try{
                DataOutputStream out = new DataOutputStream(client.getOutputStream());
                out.writeUTF("ERROR: файл отклонён");
                out.flush();
            }
            catch(IOException error){
                log.accept("Не удалось вернуть ответ: " + error.getMessage());
            }
        }
        finally{
            deadline.cancel();
        }
    }

    /**
     * Закрывает сервер и текущее соединение.
     * @throws IOException при ошибке чтения, записи или неверных данных
     */
    public void close() throws IOException
    {
        server.close();
        Socket client = active;
        if(client != null)
            client.close();
    }
}
