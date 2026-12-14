import java.awt.*;
import java.awt.event.*;
import java.nio.file.*;
import java.util.function.Consumer;
import javax.swing.*;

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
    private boolean starting;

    public TransferWindow()
    {
        super("Защищённая передача файлов — РЗСП");
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        setSize(900, 720);
        setLocationByPlatform(true);
        JPanel keys = new JPanel(new GridBagLayout());
        addField(keys, 0, "Мои ключи", identity, true);
        JButton generate = new JButton("Создать ключи");
        generate.addActionListener(e -> generate(generate));
        JButton fingerprint = new JButton("Проверить отпечаток .pub");
        fingerprint.addActionListener(e -> showFingerprint(fingerprint));
        JPanel keyActions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        keyActions.add(generate);
        keyActions.add(fingerprint);
        JPanel upper = new JPanel(new BorderLayout());
        upper.add(keys, BorderLayout.NORTH);
        upper.add(keyActions, BorderLayout.SOUTH);
        upper.setBorder(BorderFactory.createTitledBorder("Ключи: .key храните у себя; .pub передайте отдельно и сверьте SHA-256"));
        add(upper, BorderLayout.NORTH);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Отправка", senderPanel());
        tabs.addTab("Приём", receiverPanel());
        journal.setEditable(false);
        journal.setLineWrap(true);
        journal.setWrapStyleWord(true);
        JPanel center = new JPanel(new BorderLayout(8, 8));
        center.add(tabs, BorderLayout.NORTH);
        JScrollPane scroll = new JScrollPane(journal);
        scroll.setBorder(BorderFactory.createTitledBorder("Журнал"));
        center.add(scroll, BorderLayout.CENTER);
        center.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        add(center);
        stop.setEnabled(false);
        send.addActionListener(e -> send());
        start.addActionListener(e -> start());
        stop.addActionListener(e -> stop());
        addWindowListener(new WindowAdapter(){
            public void windowClosed(WindowEvent e) { stop(); }
        });
        log("По умолчанию: Кузнечик + RSA-PSS/SHA-256. Ключи на диске не зашифрованы паролем.");
    }

    private JPanel senderPanel()
    {
        JPanel panel = new JPanel(new GridBagLayout());
        addField(panel, 0, "Файл", file, false);
        addField(panel, 1, "Ключ получателя receiver.pub", recipient, false);
        addField(panel, 2, "Адрес получателя", host, null);
        addField(panel, 3, "Порт", port, null);
        addField(panel, 4, "Шифрование", cipher, null);
        addField(panel, 5, "Подпись", signing, null);
        GridBagConstraints c = constraints(1, 6);
        panel.add(send, c);
        return panel;
    }

    private JPanel receiverPanel()
    {
        JPanel panel = new JPanel(new GridBagLayout());
        addField(panel, 0, "Папка для файлов", directory, true);
        addField(panel, 1, "Доверенные .pub отправителя", trusted, true);
        addField(panel, 2, "Адрес прослушивания", bind, null);
        addField(panel, 3, "Порт", listenPort, null);
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        actions.add(start);
        actions.add(stop);
        panel.add(actions, constraints(1, 4));
        return panel;
    }

    private GridBagConstraints constraints(int x, int y)
    {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = x;
        c.gridy = y;
        c.insets = new Insets(5, 6, 5, 6);
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weightx = x == 1 ? 1 : 0;
        return c;
    }

    private void addField(JPanel panel, int row, String label, JComponent field, Boolean folder)
    {
        panel.add(new JLabel(label), constraints(0, row));
        panel.add(field, constraints(1, row));
        if(folder != null){
            JButton choose = new JButton("Выбрать…");
            choose.addActionListener(e -> {
                JFileChooser chooser = new JFileChooser();
                if(folder)
                    chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
                if(chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION)
                    ((JTextField)field).setText(chooser.getSelectedFile().getAbsolutePath());
            });
            panel.add(choose, constraints(2, row));
        }
    }

    void log(String message)
    {
        SwingUtilities.invokeLater(() -> journal.append(message + "\n"));
    }

    private Path path(JTextField field)
    {
        if(field.getText().trim().isEmpty())
            throw new IllegalArgumentException("Заполните пути к файлам и ключам");
        return Paths.get(field.getText().trim());
    }

    private int port(JTextField field)
    {
        int value = Integer.parseInt(field.getText().trim());
        if(value < 1 || value > 65535)
            throw new IllegalArgumentException("Порт должен быть от 1 до 65535");
        return value;
    }

    private void run(JButton button, CheckedAction action)
    {
        button.setEnabled(false);
        new SwingWorker<Void, Void>(){
            protected Void doInBackground() throws Exception { action.execute(); return null; }
            protected void done()
            {
                button.setEnabled(true);
                try { get(); }
                catch(Exception e) { log("Ошибка: " + (e.getCause() == null ? e.getMessage() : e.getCause().getMessage())); }
            }
        }.execute();
    }

    private void send()
    {
        try{
            Path input = path(file), keys = path(identity), receiver = path(recipient);
            int encryption = cipher.getSelectedIndex(), signature = signing.getSelectedIndex(), targetPort = port(port);
            String address = host.getText().trim();
            run(send, () -> TransferClient.send(input, keys, receiver, encryption, signature, address, targetPort, this::log));
        }
        catch(Exception e) { log("Ошибка: " + e.getMessage()); }
    }

    private void generate(JButton button)
    {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Укажите имя НОВОЙ папки ключей");
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if(chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION)
            return;
        Path target = chooser.getSelectedFile().toPath();
        run(button, () -> {
            Crypto.generateKeys(target);
            SwingUtilities.invokeLater(() -> identity.setText(target.toAbsolutePath().toString()));
            log("Ключи созданы: " + target);
        });
    }

    private void showFingerprint(JButton button)
    {
        JFileChooser chooser = new JFileChooser();
        if(chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION)
            return;
        Path key = chooser.getSelectedFile().toPath();
        run(button, () -> log(key.getFileName() + ": SHA-256 " + Crypto.fingerprint(Crypto.load(key, key.getFileName().toString().contains("gost-sign") ? "ECGOST3410-2012" : "RSA", false))));
    }

    private void start()
    {
        try{
            Path target = path(directory), keys = path(identity), sender = path(trusted);
            int number = port(listenPort);
            String address = bind.getText().trim();
            start.setEnabled(false);
            starting = true;
            new SwingWorker<TransferServer, Void>(){
                protected TransferServer doInBackground() throws Exception
                {
                    return new TransferServer(address, number, target, keys, sender, TransferWindow.this::log);
                }
                protected void done()
                {
                    try{
                        TransferServer value = get();
                        if(!isDisplayable() || !starting){
                            value.close();
                            return;
                        }
                        server = value;
                        stop.setEnabled(true);
                        new Thread(() -> {
                            try { value.run(); }
                            catch(Exception e) { log("Ошибка приёма: " + e.getMessage()); }
                            finally { SwingUtilities.invokeLater(() -> { server = null; start.setEnabled(true); stop.setEnabled(false); }); }
                        }, "file-receiver").start();
                    }
                    catch(Exception e){
                        start.setEnabled(true);
                        log("Ошибка запуска: " + (e.getCause() == null ? e.getMessage() : e.getCause().getMessage()));
                    }
                    finally { starting = false; }
                }
            }.execute();
        }
        catch(Exception e) { start.setEnabled(true); log("Ошибка: " + e.getMessage()); }
    }

    private void stop()
    {
        starting = false;
        try{
            if(server != null)
                server.close();
        }
        catch(Exception e) { log("Ошибка остановки: " + e.getMessage()); }
    }

    private interface CheckedAction { void execute() throws Exception; }
}
