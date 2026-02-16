package problems;
import java.util.*;
import java.time.LocalDateTime;

/* ================= ENUMS ================= */

enum ActionType {
    DEPOSIT,
    WITHDRAW,
    TRANSFER,
    LOGIN,
    FAILED_LOGIN
}

enum Status {
    SUCCESS,
    FAILED
}

/* ================= MODEL CLASS ================= */

class LogEntry {

    private static int counter = 1;

    private int logId;
    private String accountNumber;
    private ActionType actionType;
    private double amount;
    private LocalDateTime timestamp;
    private Status status;

    public LogEntry(String accountNumber,
                    ActionType actionType,
                    double amount,
                    Status status) {

        this.logId = counter++;
        this.accountNumber = accountNumber;
        
        this.actionType = actionType;
        this.amount = amount;
        this.timestamp = LocalDateTime.now();
        this.status = status;
    }

    public int getLogId() {
        return logId;
    }

    public String getAccountNumber() {
        return accountNumber;
    }

    public ActionType getActionType() {
        return actionType;
    }

    public double getAmount() {
        return amount;
    }

    public Status getStatus() {
        return status;
    }

    @Override
    public String toString() {
        return "LogID: " + logId +
                " | Account: " + accountNumber +
                " | Action: " + actionType +
                " | Amount: " + amount +
                " | Time: " + timestamp +
                " | Status: " + status;
    }
}

/* ================= INTERFACE ================= */

interface LogService {

    void addLog(LogEntry log);

    List<LogEntry> getLogsByAccount(String accountNumber);

    List<LogEntry> getRecentLogs(int n);

    List<LogEntry> getLogsByAction(ActionType actionType);

    List<LogEntry> detectSuspiciousLogs();
}

/* ================= IMPLEMENTATION ================= */

class LogManager implements LogService {

    private List<LogEntry> allLogs = new ArrayList<>();
    private Map<String, List<LogEntry>> accountMap = new HashMap<>();
    private Map<ActionType, List<LogEntry>> actionMap = new HashMap<>();
    private Deque<LogEntry> recentLogs = new ArrayDeque<>();

    @Override
    public void addLog(LogEntry log) {

        allLogs.add(log);

        accountMap
                .computeIfAbsent(log.getAccountNumber(), k -> new ArrayList<>())
                .add(log);

        actionMap
                .computeIfAbsent(log.getActionType(), k -> new ArrayList<>())
                .add(log);

        recentLogs.addFirst(log);
    }

    @Override
    public List<LogEntry> getLogsByAccount(String accountNumber) {
        return accountMap.getOrDefault(accountNumber, new ArrayList<>());
    }

    @Override
    public List<LogEntry> getRecentLogs(int n) {

        List<LogEntry> result = new ArrayList<>();
        int count = 0;

        for (LogEntry log : recentLogs) {
            if (count == n) break;
            result.add(log);
            count++;
        }

        return result;
    }

    @Override
    public List<LogEntry> getLogsByAction(ActionType actionType) {
        return actionMap.getOrDefault(actionType, new ArrayList<>());
    }

    @Override
    public List<LogEntry> detectSuspiciousLogs() {

        List<LogEntry> suspicious = new ArrayList<>();

        // Rule 1: More than 3 FAILED_LOGIN in last 5 logs of same account
        for (String account : accountMap.keySet()) {

            List<LogEntry> logs = accountMap.get(account);
            int size = logs.size();
            int failedCount = 0;

            for (int i = size - 1; i >= 0 && i >= size - 5; i--) {
                if (logs.get(i).getActionType() == ActionType.FAILED_LOGIN) {
                    failedCount++;
                }
            }

            if (failedCount > 3) {
                suspicious.addAll(logs);
            }
        }

        // Rule 2: Withdrawal > 50000
        for (LogEntry log : allLogs) {
            if (log.getActionType() == ActionType.WITHDRAW
                    && log.getAmount() > 50000) {
                suspicious.add(log);
            }
        }

        return suspicious;
    }
}

/* ================= MAIN DRIVER ================= */

public class SecureBankingLogManager {

    public static void main(String[] args) {

        Scanner sc = new Scanner(System.in);
        LogService manager = new LogManager();

        while (true) {

            System.out.println("\n===== Banking Log System =====");
            System.out.println("1. Add Log");
            System.out.println("2. Get Logs by Account");
            System.out.println("3. Get Recent Logs");
            System.out.println("4. Detect Suspicious Activity");
            System.out.println("5. Search by Action Type");
            System.out.println("6. Exit");

            System.out.print("Enter choice: ");
            int choice = sc.nextInt();

            switch (choice) {

                case 1:
                    System.out.print("Account Number: ");
                    String acc = sc.next();

                    System.out.print("Action (DEPOSIT/WITHDRAW/TRANSFER/LOGIN/FAILED_LOGIN): ");
                    ActionType action = ActionType.valueOf(sc.next().toUpperCase());

                    System.out.print("Amount: ");
                    double amt = sc.nextDouble();

                    System.out.print("Status (SUCCESS/FAILED): ");
                    Status status = Status.valueOf(sc.next().toUpperCase());

                    manager.addLog(new LogEntry(acc, action, amt, status));
                    System.out.println("Log Added Successfully!");
                    break;

                case 2:
                    System.out.print("Enter Account Number: ");
                    String account = sc.next();
                    manager.getLogsByAccount(account)
                            .forEach(System.out::println);
                    break;

                case 3:
                    System.out.print("Enter N: ");
                    int n = sc.nextInt();
                    manager.getRecentLogs(n)
                            .forEach(System.out::println);
                    break;

                case 4:
                    System.out.println("Suspicious Logs:");
                    manager.detectSuspiciousLogs()
                            .forEach(System.out::println);
                    break;

                case 5:
                    System.out.print("Enter Action Type: ");
                    ActionType act = ActionType.valueOf(sc.next().toUpperCase());
                    manager.getLogsByAction(act)
                            .forEach(System.out::println);
                    break;

                case 6:
                    System.out.println("Exiting...");
                    System.exit(0);
            }
        }
    }
}
