import java.awt.*;
import java.awt.event.*;
import java.nio.file.*;
import javax.swing.*;

/** Окно отправки и приёма файлов. */
public class TransferWindow extends JFrame
{
    final JTextField identity = new JTextField();
    final JTextField trusted = new JTextField();
    final JTextField recipient = new JTextField();
    final JTextField file = new JTextField();
    final JTextField directory = new JTextField();
    final JTextField host = new JTextField("127.0.0.1");
    final JTextField bind = new JTextField("127.0.0.1");
    final JTextField port = new JTextField("5050");
    final JTextField listenPort = new JTextField("5050");
    final JComboBox<String> cipher = new JComboBox<>(Crypto.CIPHERS);
    final JComboBox<String> signing = new JComboBox<>(Crypto.SIGNATURES);
    final JTextArea journal = new JTextArea();
    final JButton send = new JButton("Отправить файл");
    final JButton start = new JButton("Включить приём");
    final JButton stop = new JButton("Остановить");
    private TransferServer server;

    /**
     * Создаёт окно и подключает обработчики кнопок.
     */
    public TransferWindow()
    {
        super("Передача файлов");
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        setSize(820, 620);
        setMinimumSize(new Dimension(660, 500));
        setLocationByPlatform(true);
        JPanel keys = new JPanel(new GridLayout(0, 2, 8, 6));
        addPath(keys, "Папка моих ключей", identity, true);
        JButton generate = new JButton("Создать ключи");
        generate.addActionListener(e -> generate(generate));
        JButton fingerprint = new JButton("Отпечаток открытого ключа");
        fingerprint.addActionListener(e -> showFingerprint());
        keys.add(generate);
        keys.add(fingerprint);
        keys.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        add(keys, BorderLayout.NORTH);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Отправка", senderPanel());
        tabs.addTab("Приём", receiverPanel());
        journal.setEditable(false);
        journal.setLineWrap(true);
        journal.setWrapStyleWord(true);
        JPanel center = new JPanel(new BorderLayout(8, 8));
        center.add(tabs, BorderLayout.NORTH);
        JPanel messages = new JPanel(new BorderLayout(0, 4));
        messages.add(new JLabel("Журнал передачи"), BorderLayout.NORTH);
        messages.add(new JScrollPane(journal), BorderLayout.CENTER);
        center.add(messages, BorderLayout.CENTER);
        center.setBorder(BorderFactory.createEmptyBorder(0, 8, 8, 8));
        add(center);
        stop.setEnabled(false);
        send.addActionListener(e -> send());
        start.addActionListener(e -> start());
        stop.addActionListener(e -> stop());
        addWindowListener(new WindowAdapter(){
            /**
             * Останавливает сервер при закрытии окна.
             * @param e событие окна
             */
            public void windowClosed(WindowEvent e)
            {
                stop();
            }
        });
    }

    /**
     * Создаёт панель выбора файла, адреса и алгоритмов.
     * @return панель отправки
     */
    private JPanel senderPanel()
    {
        JPanel panel = new JPanel(new GridLayout(0, 2, 8, 6));
        addPath(panel, "Файл", file, false);
        addPath(panel, "Ключ получателя receiver.pub", recipient, false);
        addRow(panel, "Адрес получателя", host);
        addRow(panel, "Порт", port);
        addRow(panel, "Шифрование", cipher);
        addRow(panel, "Подпись", signing);
        panel.add(new JLabel());
        panel.add(send);
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        return panel;
    }

    /**
     * Создаёт панель настроек приёма.
     * @return панель приёма
     */
    private JPanel receiverPanel()
    {
        JPanel panel = new JPanel(new GridLayout(0, 2, 8, 6));
        addPath(panel, "Папка для файлов", directory, true);
        addPath(panel, "Папка ключей отправителя (.pub)", trusted, true);
        addRow(panel, "Адрес прослушивания", bind);
        addRow(panel, "Порт", listenPort);
        panel.add(start);
        panel.add(stop);
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        return panel;
    }

    /**
     * Добавляет подпись и поле в панель.
     * @param panel панель для добавления строки
     * @param label подпись поля
     * @param field поле ввода или выбора
     */
    private void addRow(JPanel panel, String label, JComponent field)
    {
        panel.add(new JLabel(label));
        panel.add(field);
    }

    /**
     * Добавляет поле пути с кнопкой выбора файла или папки.
     * @param panel панель для добавления строки
     * @param label подпись поля
     * @param field поле ввода или выбора
     * @param folder true для выбора папки
     */
    private void addPath(JPanel panel, String label, JTextField field, boolean folder)
    {
        JPanel row = new JPanel(new BorderLayout(6, 0));
        JButton choose = new JButton("Обзор");
        choose.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            if(folder)
                chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
            if(chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION)
                field.setText(chooser.getSelectedFile().getAbsolutePath());
        });
        row.add(field, BorderLayout.CENTER);
        row.add(choose, BorderLayout.EAST);
        addRow(panel, label, row);
    }

    /**
     * Пишет событие через Log4j и добавляет его в журнал окна.
     * @param message сообщение о событии
     */
    void log(String message)
    {
        Main.LOG.info(message);
        SwingUtilities.invokeLater(() -> {
            journal.append(message + "\n");
            journal.setCaretPosition(journal.getDocument().getLength());
        });
    }

    /**
     * Показывает в журнале причину ошибки фоновой операции.
     * @param e ошибка операции
     */
    private void error(Exception e)
    {
        Throwable cause = e.getCause() == null ? e : e.getCause();
        log("Ошибка: " + cause.getMessage());
    }

    /**
     * Проверяет заполнение поля и возвращает указанный путь.
     * @param field поле ввода или выбора
     * @return путь из поля
     */
    private Path path(JTextField field)
    {
        if(field.getText().trim().isEmpty())
            throw new IllegalArgumentException("Заполните пути к файлам и ключам");
        return Paths.get(field.getText().trim());
    }

    /**
     * Читает порт и проверяет диапазон от 1 до 65535.
     * @param field поле ввода или выбора
     * @return номер порта
     */
    private int port(JTextField field)
    {
        int value;
        try{
            value = Integer.parseInt(field.getText().trim());
        }
        catch(NumberFormatException e){
            throw new IllegalArgumentException("Порт должен быть целым числом от 1 до 65535");
        }
        if(value < 1 || value > 65535)
            throw new IllegalArgumentException("Порт должен быть от 1 до 65535");
        return value;
    }

    /**
     * Проверяет параметры и запускает отправку без блокировки окна.
     */
    private void send()
    {
        try{
            Path input = path(file), keys = path(identity), receiver = path(recipient);
            int encryption = cipher.getSelectedIndex();
            int signature = signing.getSelectedIndex();
            int number = port(port);
            String address = host.getText().trim();
            if(address.isEmpty())
                throw new IllegalArgumentException("Укажите адрес получателя");
            send.setEnabled(false);
            new SwingWorker<Void, Void>(){
                /**
                 * Выполняет операцию в фоновом потоке.
                 * @return null после завершения операции
                 * @throws Exception при ошибке операции с файлами, ключами или соединением
                 */
                protected Void doInBackground() throws Exception
                {
                    TransferClient.send(input, keys, receiver, encryption, signature, address, number,
                            TransferWindow.this::log);
                    return null;
                }
                /**
                 * Возвращает кнопки в рабочее состояние и проверяет результат операции.
                 */
                protected void done()
                {
                    send.setEnabled(true);
                    try{
                        get();
                    }
                    catch(Exception e){
                        error(e);
                    }
                }
            }.execute();
        }
        catch(Exception e){
            error(e);
        }
    }

    /**
     * Открывает выбор новой папки и запускает создание ключей.
     * @param button кнопка создания ключей
     */
    private void generate(JButton button)
    {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Имя новой папки ключей");
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if(chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION)
            return;
        Path target = chooser.getSelectedFile().toPath();
        button.setEnabled(false);
        new SwingWorker<Void, Void>(){
            /**
             * Выполняет операцию в фоновом потоке.
             * @return null после завершения операции
             * @throws Exception при ошибке операции с файлами, ключами или соединением
             */
            protected Void doInBackground() throws Exception
            {
                Crypto.generateKeys(target);
                return null;
            }
            /**
             * Возвращает кнопки в рабочее состояние и проверяет результат операции.
             */
            protected void done()
            {
                button.setEnabled(true);
                try{
                    get();
                    identity.setText(target.toAbsolutePath().toString());
                    log("Ключи созданы: " + target);
                }
                catch(Exception e){
                    error(e);
                }
            }
        }.execute();
    }

    /**
     * Выводит отпечаток выбранного открытого ключа.
     */
    private void showFingerprint()
    {
        JFileChooser chooser = new JFileChooser();
        if(chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION)
            return;
        Path key = chooser.getSelectedFile().toPath();
        try{
            log(key.getFileName() + ": SHA-256 " + Crypto.fingerprint(key));
        }
        catch(Exception e){
            error(e);
        }
    }

    /**
     * Проверяет настройки и запускает приём в фоновом потоке.
     */
    private void start()
    {
        try{
            if(bind.getText().trim().isEmpty())
                throw new IllegalArgumentException("Укажите адрес прослушивания");
            TransferServer value = new TransferServer(bind.getText().trim(), port(listenPort),
                    path(directory), path(identity), path(trusted), this::log);
            server = value;
            start.setEnabled(false);
            stop.setEnabled(true);
            new SwingWorker<Void, Void>(){
                /**
                 * Выполняет операцию в фоновом потоке.
                 * @return null после завершения операции
                 * @throws Exception при ошибке операции с файлами, ключами или соединением
                 */
                protected Void doInBackground() throws Exception
                {
                    try(TransferServer receiver = value){
                        receiver.run();
                    }
                    return null;
                }
                /**
                 * Возвращает кнопки в рабочее состояние и проверяет результат операции.
                 */
                protected void done()
                {
                    server = null;
                    start.setEnabled(true);
                    stop.setEnabled(false);
                    try{
                        get();
                    }
                    catch(Exception e){
                        error(e);
                    }
                }
            }.execute();
        }
        catch(Exception e){
            error(e);
        }
    }

    /**
     * Останавливает приём и закрывает активное соединение.
     */
    private void stop()
    {
        try{
            if(server != null)
                server.close();
        }
        catch(Exception e){
            error(e);
        }
    }
}
