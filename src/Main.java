import java.nio.file.*;
import javax.swing.*;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** Точка входа: окно программы и команды для работы из консоли. */
public class Main
{
    static final Logger LOG = LogManager.getLogger(Main.class);

    /**
     * Запускает окно или выполняет выбранную команду.
     * @param args аргументы командной строки
     * @throws Exception при ошибке операции с файлами, ключами или соединением
     */
    public static void main(String[] args) throws Exception
    {
        if(args.length == 0){
            SwingUtilities.invokeLater(() -> new TransferWindow().setVisible(true));
            return;
        }
        try{
            if(args[0].equals("keys") && args.length == 2){
                Crypto.generateKeys(Paths.get(args[1]));
                LOG.info("Ключи созданы: " + args[1]);
            }
            else if(args[0].equals("fingerprint") && args.length == 2){
                LOG.info("SHA-256: " + Crypto.fingerprint(Paths.get(args[1])));
            }
            else if(args[0].equals("receive") && args.length == 6){
                final TransferServer server = new TransferServer(args[1], Integer.parseInt(args[2]),
                        Paths.get(args[3]), Paths.get(args[4]), Paths.get(args[5]),
                        LOG::info);
                Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                    try{
                        server.close();
                    }
                    catch(Exception e){
                        LOG.error("Не удалось остановить приём: " + e.getMessage());
                    }
                }));
                try(TransferServer receiver = server){
                    receiver.run();
                }
            }
            else if(args[0].equals("send") && args.length == 8){
                TransferClient.send(Paths.get(args[1]), Paths.get(args[2]), Paths.get(args[3]),
                        Integer.parseInt(args[4]), Integer.parseInt(args[5]), args[6],
                        Integer.parseInt(args[7]), LOG::info);
            }
            else{
                System.out.println("Без аргументов — окно. Команды:");
                System.out.println("keys новая_папка");
                System.out.println("fingerprint открытый_ключ");
                System.out.println("receive адрес порт папка_приёма свои_ключи "
                        + "доверенные_ключи_отправителя");
                System.out.println("send файл свои_ключи receiver.pub "
                        + "шифр_0_или_1 подпись_0_или_1 адрес порт");
                System.exit(2);
            }
        }
        catch(Exception e){
            LOG.error(e.getClass().getSimpleName() + ": " + e.getMessage());
            System.exit(1);
        }
    }
}
